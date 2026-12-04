const upload = document.querySelector('[data-upload]');
if (upload) {
  const submit = upload.querySelector('[type="submit"]');
  const progress = upload.querySelector('[data-progress]');
  upload.addEventListener('submit', () => {
    submit.disabled = true;
    progress.textContent = 'Validating and analyzing your CSV…';
  });
  window.addEventListener('pageshow', () => {
    submit.disabled = false;
    progress.textContent = '';
  });
}
