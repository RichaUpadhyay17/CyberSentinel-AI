const confirmation = document.querySelector('[data-admin-confirmation]');
if (confirmation && typeof confirmation.showModal === 'function') {
  const cancel = confirmation.querySelector('[data-confirm-cancel]');
  confirmation.addEventListener('cancel', event => {
    event.preventDefault();
    window.location.assign(cancel.href);
  });
  confirmation.close();
  confirmation.showModal();
}

const authForm = document.querySelector('[data-auth-form]');
if (authForm) {
  const submit = authForm.querySelector('[type="submit"]');
  const status = authForm.querySelector('[data-auth-status]');
  const readyLabel = submit.textContent.trim();
  let submitting = false;
  const passwordControls = Array.from(authForm.querySelectorAll('[data-password-toggle]'), toggle => ({
    toggle, input: document.getElementById(toggle.getAttribute('aria-controls')),
  }));

  function setPasswordVisibility(toggle, input, visible) {
    input.type = visible ? 'text' : 'password';
    const action = visible ? 'Hide' : 'Show';
    toggle.textContent = action;
    toggle.setAttribute('aria-label', `${action} ${toggle.dataset.label}`);
  }

  for (const { toggle, input } of passwordControls) {
    toggle.hidden = false;
    toggle.addEventListener('click', () => setPasswordVisibility(toggle, input, input.type === 'password'));
  }

  authForm.addEventListener('submit', event => {
    if (submitting) {
      event.preventDefault();
      return;
    }
    submitting = true;
    submit.disabled = true;
    submit.textContent = submit.dataset.pendingLabel;
    status.textContent = submit.dataset.pendingLabel;
  });

  window.addEventListener('pageshow', () => {
    submitting = false;
    submit.disabled = false;
    submit.textContent = readyLabel;
    status.textContent = '';
    for (const { toggle, input } of passwordControls) {
      setPasswordVisibility(toggle, input, false);
    }
  });

  authForm.querySelector('[aria-invalid="true"], [data-auth-error]')?.focus();
}

const upload = document.querySelector('[data-upload]');
if (upload) {
  const file = upload.elements.namedItem('file');
  const override = upload.elements.namedItem('override_rules');
  const dropZone = upload.querySelector('[data-drop-zone]');
  const fileLabel = upload.querySelector('[data-file-label]');
  const selected = upload.querySelector('[data-selected-file]');
  const replace = upload.querySelector('[data-replace-file]');
  const remove = upload.querySelector('[data-remove-file]');
  const submit = upload.querySelector('[type="submit"]');
  const progress = upload.querySelector('[data-progress]');
  const fileStatus = upload.querySelector('[data-file-status]');
  const fileError = document.getElementById('file-error');
  const errors = document.getElementById('upload-errors');
  const maxBytes = Number(upload.dataset.maxBytes);
  const fileSize = new Intl.NumberFormat(undefined, { maximumFractionDigits: 1 });
  const controls = [file, replace, remove, submit, ...upload.querySelectorAll('.rules input, .rules select')];
  let submitting = false;

  upload.querySelector('[data-drop-hint]').hidden = false;
  upload.querySelector('.rule-fields').addEventListener('input', () => {
    override.checked = true;
  });

  function renderFile(announce = false) {
    const picked = file.files[0];
    file.hidden = Boolean(picked);
    fileLabel.hidden = Boolean(picked);
    selected.hidden = !picked;
    if (picked) {
      selected.querySelector('[data-file-name]').textContent = picked.name;
      const size = picked.size < 1024 ? `${picked.size} B`
        : picked.size < 1024 ** 2 ? `${fileSize.format(picked.size / 1024)} KiB`
          : `${fileSize.format(picked.size / 1024 ** 2)} MiB`;
      selected.querySelector('[data-file-size]').textContent = size;
      if (announce) fileStatus.textContent = `Selected ${picked.name}, ${size}.`;
    } else if (announce) {
      fileStatus.textContent = 'No file selected.';
    }
  }

  function updateFile(message = '') {
    errors.hidden = true;
    const picked = file.files[0];
    if (!message && picked && !picked.name.toLowerCase().endsWith('.csv')) {
      message = 'Choose a file with a .csv extension.';
    }
    if (!message && picked && picked.size > maxBytes) {
      message = 'The file exceeds the size limit shown below.';
    }
    if (message) file.value = '';
    fileError.textContent = message;
    file.setAttribute('aria-invalid', String(Boolean(message)));
    renderFile(true);
    (file.files.length ? replace : file).focus();
  }

  file.addEventListener('change', () => updateFile());
  replace.addEventListener('click', () => file.click());
  remove.addEventListener('click', () => {
    file.value = '';
    updateFile();
  });

  dropZone.addEventListener('dragover', event => {
    if (!Array.from(event.dataTransfer.types).includes('Files')) return;
    event.preventDefault();
    event.dataTransfer.dropEffect = submitting ? 'none' : 'copy';
    dropZone.classList.toggle('dragging', !submitting);
  });
  dropZone.addEventListener('dragleave', event => {
    if (!dropZone.contains(event.relatedTarget)) dropZone.classList.remove('dragging');
  });
  dropZone.addEventListener('drop', event => {
    if (!Array.from(event.dataTransfer.types).includes('Files')) return;
    event.preventDefault();
    dropZone.classList.remove('dragging');
    if (submitting) return;
    if (event.dataTransfer.files.length === 1) {
      file.files = event.dataTransfer.files;
      updateFile();
    } else {
      updateFile('Drop one CSV file at a time.');
    }
  });

  function setSubmitting(active) {
    submitting = active;
    for (const control of controls) control.disabled = active;
    progress.textContent = active ? 'Analysing records…' : '';
  }

  function showErrors(messages) {
    const items = messages.map(message => {
      const item = document.createElement('li');
      item.textContent = message;
      return item;
    });
    errors.querySelector('ul').replaceChildren(...items);
    errors.hidden = false;
    errors.focus();
  }

  upload.addEventListener('submit', async event => {
    event.preventDefault();
    if (submitting) return;
    const body = new FormData(upload);
    errors.hidden = true;
    setSubmitting(true);
    try {
      const response = await fetch(upload.action, {
        method: 'POST', body, headers: { Accept: 'application/json' },
      });
      const result = response.headers.get('Content-Type')?.includes('application/json')
        ? await response.json() : {};
      if (response.ok && result.location) {
        window.location.assign(result.location);
        return;
      }
      setSubmitting(false);
      showErrors(result.errors || ['The server could not analyse the file. Try again.']);
    } catch {
      setSubmitting(false);
      showErrors(['The request could not be completed. Check your connection and try again.']);
    }
  });

  window.addEventListener('pageshow', () => {
    setSubmitting(false);
    renderFile();
  });
  renderFile();
}

const exportsMenu = document.querySelector('[data-export-menu]');
if (exportsMenu) {
  document.addEventListener('click', event => {
    if (!exportsMenu.contains(event.target)) exportsMenu.open = false;
  });
  exportsMenu.addEventListener('focusout', event => {
    if (event.relatedTarget && !exportsMenu.contains(event.relatedTarget)) exportsMenu.open = false;
  });
  exportsMenu.addEventListener('keydown', event => {
    if (event.key === 'Escape' && exportsMenu.open) {
      exportsMenu.open = false;
      exportsMenu.querySelector('summary').focus();
    }
  });
}
