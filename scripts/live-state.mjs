// Where the running helper keeps accounts.json, as seen by the offline scripts.
//
// macOS puts it under Application Support, which a Linux container or a Windows machine does not
// have. PROXMAN_STATE_DIR is the helper's own --state-dir, so the same verification scripts work on
// every platform the product claims (D1/D7) without a second code path.
import { homedir } from 'node:os';
import { join } from 'node:path';

// One copy of the macOS path: an exported constant computed from the real home ignored the
// injectable `home` argument and was referenced by nothing.
const macOSStateDir = home => join(home, 'Library', 'Application Support', 'Proxman');

export function stateDirectory(env = process.env, home = homedir()) {
  const override = String(env.PROXMAN_STATE_DIR || '').trim();
  return override || macOSStateDir(home);
}

export function stateFile(env = process.env, home = homedir()) {
  return join(stateDirectory(env, home), 'accounts.json');
}
