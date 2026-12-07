// Imported first by every test file. Strips ambient deployment environment variables and resets TMPDIR/TMP/TEMP
// away from T3 Code's userdata folder so tests always run hermetically in the system temp dir.
for (const k of Object.keys(process.env)) {
  if (/^(T3_DISPATCHER_|GROK_|FAKE_)/.test(k)) {
    delete process.env[k];
  }
}
for (const k of ['TMPDIR', 'TMP', 'TEMP']) {
  if (/\.t3[/\\]userdata/.test(process.env[k] || '')) {
    delete process.env[k];
  }
}
