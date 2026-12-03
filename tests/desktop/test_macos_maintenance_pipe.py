"""#47 regression: the production drain-tail pipe predicate on real Darwin pipes.

XNU's pipe_stat reports st_uid/st_gid of the *calling* credential. The app is
unprivileged, so the former `st_uid==0` owner predicate refused every genuine
root-helper tail with EPROTO at the Receive phase, leaving Prepare-and-quit
Unknown with the helper still running. This test compiles the exact production
function text and checks it accepts a genuine non-blocking close-on-exec read end
and refuses every changed property.
"""
from pathlib import Path
import os
import re
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / 'desktop/native/macos-installed-native/src/android_registration.m'


def production_function(signature: str) -> str:
    text = SOURCE.read_text()
    start = text.index(signature)
    end = text.index('\n}\n', start) + 3
    return text[start:end]


PIPE_SIGNATURE = "static int maintenance_pipe_same(mrk_android_client *c,int fd,const struct stat *before) {"


HARNESS = r"""
#include <sys/stat.h>
#include <sys/types.h>
#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>
typedef struct { int unused; } mrk_android_client;
PREDICATE
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "failed line %d: %s\n", __LINE__, #x); return 1; } } while (0)
static int prepared(int fds[2]) {
    if (pipe(fds)) return 0;
    if (fds[0] < 3) { int moved = fcntl(fds[0], F_DUPFD, 3); close(fds[0]); fds[0] = moved; }
    return fds[0] >= 3 && fcntl(fds[0], F_SETFL, O_NONBLOCK) == 0 && fcntl(fds[0], F_SETFD, FD_CLOEXEC) == 0;
}
int main(void) {
    mrk_android_client c = {0};
    int fds[2], other[2];
    CHECK(prepared(fds) && prepared(other));
    struct stat identity, foreign;
    CHECK(fstat(fds[0], &identity) == 0 && fstat(other[0], &foreign) == 0);
    /* Darwin documents the caller projection for anonymous pipes. */
    CHECK(S_ISFIFO(identity.st_mode) && identity.st_uid == geteuid() && identity.st_gid == getegid());
    CHECK(maintenance_pipe_same(&c, fds[0], &identity));
    int negatives = 0;
    /* A different pipe (same flags) is not the original identity. */
    CHECK(!maintenance_pipe_same(&c, other[0], &identity)); negatives++;
    CHECK(!maintenance_pipe_same(&c, fds[0], &foreign)); negatives++;
    /* Write end, blocking read end, missing close-on-exec, appended flags. */
    CHECK(!maintenance_pipe_same(&c, fds[1], &identity)); negatives++;
    CHECK(fcntl(fds[0], F_SETFL, 0) == 0); CHECK(!maintenance_pipe_same(&c, fds[0], &identity)); negatives++;
    CHECK(fcntl(fds[0], F_SETFL, O_NONBLOCK) == 0); CHECK(maintenance_pipe_same(&c, fds[0], &identity));
    CHECK(fcntl(fds[0], F_SETFD, 0) == 0); CHECK(!maintenance_pipe_same(&c, fds[0], &identity)); negatives++;
    CHECK(fcntl(fds[0], F_SETFD, FD_CLOEXEC) == 0); CHECK(maintenance_pipe_same(&c, fds[0], &identity));
    CHECK(fcntl(fds[0], F_SETFL, O_NONBLOCK | O_ASYNC) == 0 || 1);
    if (fcntl(fds[0], F_GETFL) & O_ASYNC) { CHECK(!maintenance_pipe_same(&c, fds[0], &identity)); negatives++; }
    CHECK(fcntl(fds[0], F_SETFL, O_NONBLOCK) == 0);
    /* A regular file opened read-only/non-blocking is not a FIFO. */
    char path[] = "/tmp/mrk-pipe-XXXXXX"; int file = mkstemp(path); CHECK(file >= 0); unlink(path);
    int ro = open("/dev/null", O_RDONLY | O_NONBLOCK | O_CLOEXEC); CHECK(ro >= 3);
    struct stat devnull; CHECK(fstat(ro, &devnull) == 0);
    CHECK(!maintenance_pipe_same(&c, ro, &devnull)); negatives++;
    /* Descriptors below 3 are refused even if otherwise valid. */
    CHECK(!maintenance_pipe_same(&c, 0, &identity)); negatives++;
    close(file); close(ro);
    /* The former uid-0 owner predicate is unsatisfiable for a non-root caller. */
    const int former_owner_holds = identity.st_uid == 0;
    printf("{\"genuineAccepted\":true,\"negativeCases\":%d,\"callerUid\":%u,\"formerOwnerPredicateHolds\":%s}\n",
        negatives, (unsigned)identity.st_uid, former_owner_holds ? "true" : "false");
    return 0;
}
"""


# Exercise the actual poll and drain step while injecting syscall results.
POLL_HARNESS = r"""
#include <assert.h>
#include <errno.h>
#include <stdint.h>
#include <string.h>
#include <sys/event.h>
#include <sys/stat.h>
#include <unistd.h>
typedef struct {
    struct { int slots[8]; } facts;
    int watcher_fd, peer_pid, peer_exited, role, maintenance_phase, tail_valid, tail_fd, tail_eof;
    struct stat tail_identity;
} mrk_android_client;

static int polls, reads, allow_retry, checkpoint_phase, emit_exit, fail_code;
static int client_valid(mrk_android_client *c) { return c != NULL; }
static int client_enter(mrk_android_client *c, int mode) { return c && mode == 1; }
static int client_leave(mrk_android_client *c, int ready) { return c && ready; }
static int client_point(mrk_android_client *c, uint32_t cleanup) {
    checkpoint_phase = cleanup;
    return c && allow_retry;
}
static void client_failure(mrk_android_client *c, int code, int unknown) {
    assert(c && unknown); fail_code = code;
}
static int maintenance_pipe_same(mrk_android_client *c, int fd, const struct stat *before) {
    return fd == c->tail_fd && before == &c->tail_identity;
}
static int next_poll(struct kevent *event) {
    if (++polls == 1) { errno = EINTR; return -1; }
    if (!emit_exit) return 0;
    EV_SET(event, 99, EVFILT_PROC, EV_EOF, NOTE_EXIT, 0, NULL);
    return 1;
}
static ssize_t next_read(uint8_t *out) {
    if (++reads == 1) { errno = EINTR; return -1; }
    if (reads == 2) { *out = 42; return 1; }
    return 0;
}
#define MRK_ANDROID_MAINTENANCE_BYTES 384
#define kevent(fd, changes, nchanges, event, nevents, timeout) ((void)(timeout), next_poll(event))
#define read(fd, output, capacity) next_read(output)
PRODUCTION_POLL
PRODUCTION_STEP
int main(void) {
    mrk_android_client c = {.role=3, .maintenance_phase=5, .tail_valid=1, .watcher_fd=7, .peer_pid=99};
    c.facts.slots[6] = c.facts.slots[7] = 2;
    assert(!maintenance_peer_poll(&c, 0));
    assert(polls == 1 && checkpoint_phase == 0 && !c.peer_exited);
    polls = 0; allow_retry = 1;
    uint8_t out; uint32_t bytes, eof, exited;
    assert(mrk_android_maintenance_step(&c, &out, 1, &bytes, &eof, &exited));
    assert(!bytes && !eof && !exited && polls == 2 && checkpoint_phase == 1);
    assert(mrk_android_maintenance_step(&c, &out, 1, &bytes, &eof, &exited));
    assert(bytes == 1 && out == 42 && !eof && !exited);
    emit_exit = 1; polls = 0;
    assert(mrk_android_maintenance_step(&c, &out, 1, &bytes, &eof, &exited));
    assert(!bytes && eof && exited && polls == 2 && !fail_code);
}
"""


@unittest.skipUnless(sys.platform == 'darwin', 'Darwin pipe semantics')
class MaintenancePipeTests(unittest.TestCase):
    def test_source_has_no_root_owner_pipe_predicate(self):
        predicate = production_function(PIPE_SIGNATURE)
        self.assertNotIn('st_uid==0', predicate)
        self.assertIn('now.st_uid==geteuid()', predicate)
        self.assertIn('now.st_gid==getegid()', predicate)
        # Every original identity field is still compared.
        for field in ('st_dev', 'st_ino', 'st_mode', 'st_uid', 'st_gid', 'st_nlink', 'st_flags'):
            self.assertRegex(predicate, rf'now\.{field}==before->{field}')
        self.assertIn('fcntl(fd,F_GETFD)==FD_CLOEXEC', predicate)
        self.assertIn('S_ISFIFO(now.st_mode)', predicate)

    def test_real_pipe_predicate(self):
        code = HARNESS.replace('PREDICATE', production_function(PIPE_SIGNATURE))
        result = self.compile_and_run(code)
        self.assertRegex(result.stdout, r'"negativeCases":(7|8)')
        if os.geteuid() != 0:
            self.assertIn('"formerOwnerPredicateHolds":false', result.stdout)

    def compile_and_run(self, code):
        with tempfile.TemporaryDirectory(prefix='mrk-pipe-') as directory:
            source, binary = Path(directory) / 'pipe.c', Path(directory) / 'pipe'
            source.write_text(code)
            compiled = subprocess.run(['/usr/bin/clang', '-std=c11', '-Wall', '-Wextra', '-Werror', str(source), '-o', str(binary)],
                                      capture_output=True, text=True, timeout=60)
            self.assertEqual(compiled.returncode, 0, compiled.stderr)
            result = subprocess.run([str(binary)], capture_output=True, text=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            return result

    def test_interrupted_tail_and_exit_observations(self):
        poll = production_function("static int maintenance_peer_poll(mrk_android_client *c,uint32_t cleanup) {")
        step = production_function("int mrk_android_maintenance_step(")
        self.compile_and_run(POLL_HARNESS.replace("PRODUCTION_POLL", poll).replace("PRODUCTION_STEP", step))


if __name__ == '__main__':
    unittest.main()
