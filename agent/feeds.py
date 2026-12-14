"""Public vulnerability feeds with explicit unknown/error states and bounded requests."""
from __future__ import annotations
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, quote
import json
import math
import re
import threading
import time

from .exploits import ExploitLists


class FeedError(RuntimeError):
    pass


def fetch_json(url, payload=None, timeout=20):
    data=json.dumps(payload).encode() if payload is not None else None
    headers={'Accept':'application/json','User-Agent':'GuardPolicy/1.0 (academic security agent)'}
    if data is not None:headers['Content-Type']='application/json'
    for attempt in range(3):
        try:
            with urlopen(Request(url,data=data,headers=headers),timeout=timeout) as response:
                content=response.read(32*1024*1024+1)
                if len(content)>32*1024*1024:raise FeedError('Feed response exceeds 32 MiB')
                return json.loads(content)
        except HTTPError as error:
            if error.code not in (429,500,502,503,504) or attempt==2:
                raise FeedError(f'Feed HTTP {error.code}: {url.split("?")[0]}') from error
        except (URLError,TimeoutError,OSError,json.JSONDecodeError) as error:
            if attempt==2:raise FeedError(f'Feed unavailable: {url.split("?")[0]} ({type(error).__name__})') from error
        time.sleep(.5*(2**attempt))
    raise FeedError('Feed retries exhausted')


def cvss3(vector):
    """CVSS v3 base-score equations; other versions remain unknown, never guessed."""
    if not isinstance(vector,str) or not vector.startswith(('CVSS:3.0/','CVSS:3.1/')):return None
    try:
        values=dict(item.split(':',1) for item in vector.split('/')[1:])
        if values['S'] not in ('U','C'):return None
        av={'N':.85,'A':.62,'L':.55,'P':.2}[values['AV']]
        ac={'L':.77,'H':.44}[values['AC']]
        pr=({'N':.85,'L':.62,'H':.27} if values['S']=='U' else {'N':.85,'L':.68,'H':.5})[values['PR']]
        ui={'N':.85,'R':.62}[values['UI']]
        ci={'N':0,'L':.22,'H':.56}
        isc=1-(1-ci[values['C']])*(1-ci[values['I']])*(1-ci[values['A']])
        impact=6.42*isc if values['S']=='U' else 7.52*(isc-.029)-3.25*(isc-.02)**15
        if impact<=0:return 0.0
        total=impact+8.22*av*ac*pr*ui
        if values['S']=='C':total*=1.08
        return math.ceil(round(min(total,10),10)*10)/10
    except (KeyError,ValueError,TypeError):return None


def normalize_advisory(data, package=None, ecosystem=None):
    if not isinstance(data,dict) or not data.get('id'):raise FeedError('Malformed vulnerability record')
    aliases=data.get('aliases',[])
    cves=[value for value in [data['id']]+aliases if re.fullmatch(r'CVE-[0-9]{4}-[0-9]{4,}',value)]
    affected=data.get('affected',[])
    def identity(value):
        return re.sub(r'[-_.]+', '-', value).lower() if ecosystem == 'PyPI' else value.casefold() if ecosystem == 'NuGet' else value

    relevant = [
        item for item in affected
        if package is None or (
            item.get('package', {}).get('ecosystem') == ecosystem
            and identity(item.get('package', {}).get('name', '')) == identity(package)
        )
    ]
    scores=[]
    for entry in data.get('severity',[])+[s for a in relevant for s in a.get('severity',[])]:
        score=cvss3(entry.get('score'))
        if score is not None:scores.append(score)
    fixes=[]
    for item in relevant:
        for version_range in item.get('ranges',[]):
            for event in version_range.get('events',[]):
                if version_range.get('type') != 'GIT' and event.get('fixed'):fixes.append(event['fixed'])
    references=[r['url'] for r in data.get('references',[]) if isinstance(r.get('url'),str)]
    return {'id':data['id'],'cve':cves[0] if cves else None,'aliases':aliases,
        'summary':data.get('summary') or data.get('details','')[:240],
        'cvss':max(scores) if scores else None,'fixed_versions':list(dict.fromkeys(fixes)),
        'references':references,'withdrawn':bool(data.get('withdrawn')),
        'published':data.get('published'),'modified':data.get('modified')}


class Feeds:
    def __init__(self,osv='https://api.osv.dev/v1',epss='https://api.first.org/data/v1/epss',lists=None):
        self.osv=osv.rstrip('/');self.epss=epss
        self.lists=lists or ExploitLists()
        self._cache={};self._lock=threading.Lock()

    def _record(self,identifier):
        with self._lock:
            cached=self._cache.get(identifier)
            if cached and time.monotonic()-cached[0]<60:return cached[1]
        data=fetch_json(self.osv+'/vulns/'+quote(identifier,safe=''))
        with self._lock:self._cache[identifier]=(time.monotonic(),data)
        return data

    def scan(self,inventory):
        queries={}
        for dep in inventory.dependencies:
            queries.setdefault((dep.ecosystem,dep.name,dep.version),[]).append(dep)
        keys=list(queries)
        pairs = []
        for start in range(0, len(keys), 100):
            pending = [(key, None) for key in keys[start:start+100]]
            seen = set()
            while pending:
                payload = {'queries': []}
                for (ecosystem, package, version), token in pending:
                    item = {'package': {'ecosystem': ecosystem, 'name': package}, 'version': version}
                    if token:
                        item['page_token'] = token
                    payload['queries'].append(item)
                response = fetch_json(self.osv + '/querybatch', payload)
                results = response.get('results')
                if not isinstance(results, list) or len(results) != len(pending):
                    raise FeedError('Incomplete OSV batch response')
                next_page = []
                for (key, _), result in zip(pending, results):
                    if not isinstance(result, dict) or result.get('error'):
                        raise FeedError('Invalid OSV query response')
                    for advisory in result.get('vulns', []):
                        if not advisory.get('id'):
                            raise FeedError('OSV finding lacks an identifier')
                        pairs.append((key, advisory['id']))
                    token = result.get('next_page_token')
                    if token:
                        if (key, token) in seen or len(seen) >= 1000:
                            raise FeedError('OSV pagination limit reached')
                        seen.add((key, token))
                        next_page.append((key, token))
                pending = next_page
        pairs = list(dict.fromkeys(pairs))
        identifiers=list(dict.fromkeys(identifier for _,identifier in pairs))
        with ThreadPoolExecutor(max_workers=4,thread_name_prefix='advisory') as pool:
            records=dict(zip(identifiers,pool.map(self._record,identifiers)))
        findings=[]
        for key,identifier in pairs:
            record=normalize_advisory(records[identifier], key[1], key[0])
            if record['withdrawn']:continue
            for dep in queries[key]:
                findings.append(record|{'ecosystem':dep.ecosystem,'package':dep.name,
                    'version':dep.version,'manifest':dep.manifest,'direct':dep.direct,
                    'epss':None,'epss_date':None,'kev':None,'public_exploit':None})
        cves=sorted({f['cve'] for f in findings if f['cve']})
        epss_results={};enrichment_errors=[]
        for start in range(0,len(cves),50):
            try:
                result=fetch_json(self.epss+'?'+urlencode({'cve':','.join(cves[start:start+50])}))
                if result.get('status')!='OK' or not isinstance(result.get('data'),list):raise FeedError('Invalid EPSS response')
                for row in result['data']:
                    probability=float(row['epss'])
                    if not math.isfinite(probability) or not 0<=probability<=1:raise FeedError('Invalid EPSS probability')
                    epss_results[row['cve']]=(probability,row.get('date'))
            except (FeedError,KeyError,TypeError,ValueError) as error:enrichment_errors.append(str(error))
        for finding in findings:
            if finding['cve'] in epss_results:
                finding['epss'],finding['epss_date']=epss_results[finding['cve']]
        enrichment_errors+=self.lists.mark(findings)
        # Stable ordering preserves unknown scores without presenting them as measured zero.
        findings.sort(key=lambda f:(-(f['epss'] if f['epss'] is not None else -1),
                                   -(f['cvss'] if f['cvss'] is not None else -1),f['id']))
        return {'findings':findings,'lookup_complete':True,'enrichment_errors':enrichment_errors,
            'checked_packages':len(keys),'timestamp':datetime.now(timezone.utc).isoformat()}
