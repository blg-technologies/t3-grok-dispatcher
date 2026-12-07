// Is a path a linked git worktree of one project? A thread controls its worktree, so before any git command runs
// there the worktree must be a real directory outside the project checkout whose .git is a plain file (not a
// directory, not a symlink) holding exactly one "gitdir: PATH" line that names a record directly under the
// project's own .git/worktrees/; that record must point back at this worktree, and its commondir must be the
// project's .git. Anything else could make git read another checkout (a forbidden or protected repo) or a .git the
// thread wrote, with its own objects, refs, config and filters.
//
// The thread can still rewrite the record between this check and a git command. The server runs worktree git with
// GIT_DIR, GIT_COMMON_DIR and GIT_WORK_TREE pinned to the values checked here (worktreeGitEnv), which keeps objects,
// config and the index on the checked repository; git still resolves refs through the record's commondir, so the
// server re-checks the record after its git calls and discards the results if it changed.
import fs from 'node:fs';
import path from 'node:path';

const real = (p) => {
  try { return fs.realpathSync(p); } catch { return null; }
};

// Thread-writable files are read without blocking or following links: O_NONBLOCK so a FIFO put in their place cannot
// hang the server on open, O_NOFOLLOW so a symlink is refused, and only a regular file of at most 4 KiB is read.
const readSmall = (p) => {
  let fd = null;
  try {
    fd = fs.openSync(p, fs.constants.O_RDONLY | fs.constants.O_NONBLOCK | fs.constants.O_NOFOLLOW);
    const st = fs.fstatSync(fd);
    if (!st.isFile() || st.size > 4096) return null;
    const buf = Buffer.alloc(st.size);
    const n = fs.readSync(fd, buf, 0, st.size, 0);
    return buf.subarray(0, n).toString('utf8');
  } catch {
    return null;
  } finally {
    if (fd !== null) { try { fs.closeSync(fd); } catch { /* ignore */ } }
  }
};

// Returns { problem: null, missing: false, gitEnv } when the worktree is fine, else { problem, missing, gitEnv: null }.
// missing is true when the worktree directory itself is gone (cleaned up), as opposed to present but not valid.
export function inspectLinkedWorktree(worktreePath, projectPath) {
  const fail = (problem, missing = false) => ({ problem, missing, gitEnv: null });
  const realProj = projectPath ? real(projectPath) : null;
  if (!realProj) return fail('project path does not exist');
  const realWt = worktreePath ? real(worktreePath) : null;
  if (!realWt) return fail('worktree path does not exist', true);
  if (realWt === realProj || realWt.startsWith(`${realProj}${path.sep}`)) {
    return fail('worktree is the project checkout or inside it');
  }
  const dotGit = path.join(realWt, '.git');
  let st;
  try { st = fs.lstatSync(dotGit); } catch { st = null; }
  if (!st || !st.isFile()) return fail('worktree .git is not a linked-worktree file');
  // Git's own format: one line, "gitdir: " then the path, optionally a final newline. Nothing else is accepted.
  const m = /^gitdir: ([^\r\n]+)\n?$/.exec(readSmall(dotGit) ?? '');
  const gitdir = m ? real(path.resolve(realWt, m[1])) : null;
  const projGitDir = real(path.join(realProj, '.git'));
  const worktreesDir = real(path.join(realProj, '.git', 'worktrees'));
  if (!gitdir || !projGitDir || !worktreesDir || path.dirname(gitdir) !== worktreesDir) {
    return fail('worktree .git does not point into the project repository');
  }
  const back = (readSmall(path.join(gitdir, 'gitdir')) ?? '').trim();
  if (!back || real(path.resolve(gitdir, back)) !== dotGit) {
    return fail('project worktree record does not point back at this worktree');
  }
  const common = (readSmall(path.join(gitdir, 'commondir')) ?? '').trim();
  if (!common || real(path.resolve(gitdir, common)) !== projGitDir) {
    return fail('project worktree record does not share the project repository');
  }
  return {
    problem: null,
    missing: false,
    gitEnv: { GIT_DIR: gitdir, GIT_COMMON_DIR: projGitDir, GIT_WORK_TREE: realWt },
  };
}

// Returns null when the worktree is fine, else a short reason.
export function linkedWorktreeProblem(worktreePath, projectPath) {
  return inspectLinkedWorktree(worktreePath, projectPath).problem;
}
