'use strict';

{
  const video = document.getElementById('space-video');
  const sources = document.getElementById('space-video-sources');
  const reducedMotion = matchMedia('(prefers-reduced-motion: reduce)');
  const narrowScreen = matchMedia('(max-width: 760px)');
  const connection = navigator.connection;

  function updatePlayback() {
    const posterOnly = reducedMotion.matches || narrowScreen.matches
      || video.dataset.saveData === 'on' || connection?.saveData;
    if (posterOnly) {
      video.classList.remove('is-ready');
      if (video.firstElementChild) {
        video.pause();
        video.replaceChildren();
        video.load();
      }
      return;
    }
    if (document.hidden) {
      video.pause();
      return;
    }
    if (!video.firstElementChild) video.append(sources.content.cloneNode(true));
    if (video.paused) video.play().catch(() => { /* Keep the poster if playback is blocked. */ });
  }

  video.muted = true;
  video.addEventListener('playing', () => video.classList.add('is-ready'));
  document.addEventListener('visibilitychange', updatePlayback);
  reducedMotion.addEventListener('change', updatePlayback);
  narrowScreen.addEventListener('change', updatePlayback);
  connection?.addEventListener('change', updatePlayback);
  updatePlayback();
}
