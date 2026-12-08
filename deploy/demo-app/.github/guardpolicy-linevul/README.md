# GuardPolicy LineVul inference

The files in `linevul/` mirror GuardPolicy's `linevul/` directory.
Make changes there first and copy `analyzers.py`, `infer.py`, `model.py`,
`source.py`, and `provenance.json` here. GuardPolicy tests compare the files byte for byte.
The workflow downloads weights and the tokenizer from the recorded provenance.
It runs cppcheck and flawfinder on the selected C/C++ files and includes
diagnostics within scored function spans in the source review artifact.

The model comes from Fu and Tantithamthavorn, *LineVul: A Transformer-based
Line-Level Vulnerability Prediction* (MSR 2022).
[Paper](https://doi.org/10.1145/3524842.3528452) ·
[Upstream replication package](https://github.com/awsm-research/LineVul) ·
[MIT license](https://github.com/awsm-research/LineVul/blob/main/LICENSE)
