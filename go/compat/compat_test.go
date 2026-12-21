// Copyright 2026 The cladefs Authors. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

// Tests of go/compat.sh, which fails a change of the control and mount APIs that breaks a caller
// of the last build's (doc-28, board 10056): in a repository of their own holding this tree's
// .proto, which go/compat.sh checks (crates/cladefs_proto/proto, crates/machined/proto), a commit before
// and one after.
package compat_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The directories of .proto go/compat.sh checks, relative to the repository's root: each is in
// the tests' repositories as in this tree, so that none is new since their base (board 13744).
var protos = []string{"crates/cladefs_proto/proto", "crates/machined/proto"}

// repo is a repository whose first commit, base, holds this tree's .proto (protos).
type repo struct {
	t    *testing.T
	dir  string
	base string
}

func newRepo(t *testing.T) *repo {
	r := &repo{t: t, dir: t.TempDir()}
	r.git("init", "-q", "-b", "main")
	r.git("config", "user.name", "Test")
	r.git("config", "user.email", "test@example.com")
	for _, dir := range protos {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(r.dir, dir)), 0o755); err != nil {
			t.Fatal(err)
		}
		copied := exec.Command("cp", "-RL", filepath.Join("../..", dir), filepath.Join(r.dir, dir))
		if out, err := copied.CombinedOutput(); err != nil {
			t.Fatalf("copying %s: %v: %s", dir, err, out)
		}
	}
	r.base = r.commit("base")
	return r
}

func (r *repo) git(args ...string) string {
	r.t.Helper()
	out, err := exec.Command("git", append([]string{"-C", r.dir}, args...)...).CombinedOutput()
	if err != nil {
		r.t.Fatalf("git %v: %v: %s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// edit replaces old, which must be there, by new in the .proto at path, under crates/cladefs_proto/proto.
func (r *repo) edit(path, old, new string) {
	r.t.Helper()
	file := filepath.Join(r.dir, "crates/cladefs_proto/proto", path)
	text, err := os.ReadFile(file)
	if err != nil {
		r.t.Fatal(err)
	}
	if !strings.Contains(string(text), old) {
		r.t.Fatalf("%s holds no %q", path, old)
	}
	if err := os.WriteFile(file, []byte(strings.Replace(string(text), old, new, 1)), 0o644); err != nil {
		r.t.Fatal(err)
	}
}

func (r *repo) commit(message string) string {
	r.git("add", "-A")
	r.git("commit", "-q", "--allow-empty", "-m", message)
	return r.git("rev-parse", "HEAD")
}

// resolveGoBin locates the Bazel-provided Go binary from runfiles when BAZEL_GO_BIN is set,
// returning an absolute path so go/buf.sh finds Go even under Bazel's sanitized PATH.
func resolveGoBin() string {
	if goEnv := os.Getenv("GO"); goEnv != "" {
		return goEnv
	}
	rel := os.Getenv("BAZEL_GO_BIN")
	if rel == "" {
		return ""
	}
	if filepath.IsAbs(rel) {
		return rel
	}
	for _, root := range []string{os.Getenv("RUNFILES_DIR"), os.Getenv("TEST_SRCDIR")} {
		if root == "" {
			continue
		}
		candidate := filepath.Join(root, rel)
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			if resolved, err := filepath.EvalSymlinks(candidate); err == nil {
				return resolved
			}
			return candidate
		}
	}
	return ""
}

// check runs go/compat.sh against the base: its exit status and what it said.
func (r *repo) check() (int, string) {
	r.t.Helper()
	script, err := filepath.Abs("../compat.sh")
	if err != nil {
		r.t.Fatal(err)
	}
	ran := exec.Command(script, r.base)
	ran.Dir = r.dir
	if goBin := resolveGoBin(); goBin != "" {
		env := make([]string, 0, len(os.Environ())+1)
		for _, entry := range os.Environ() {
			if !strings.HasPrefix(entry, "GO=") {
				env = append(env, entry)
			}
		}
		env = append(env, "GO="+goBin)
		ran.Env = env
	}
	out, err := ran.CombinedOutput()
	if exit, ok := err.(*exec.ExitError); ok {
		return exit.ExitCode(), string(out)
	} else if err != nil {
		r.t.Fatalf("running go/compat.sh: %v", err)
	}
	return 0, string(out)
}

const cladefsd = "cladefs/cladefsd/v1/cladefsd.proto"

func TestAFieldAddedBreaksNoCaller(t *testing.T) {
	r := newRepo(t)
	r.edit(cladefsd, "  string peer = 2;\n", "  string peer = 2;\n  uint64 deadline = 6;\n")
	r.commit("MigrateCell takes a deadline")
	status, said := r.check()
	if status != 0 || strings.Contains(said, "crates/cladefs_proto/proto") {
		t.Fatalf("status %d: %s", status, said)
	}
}

func TestARenamedOrRenumberedFieldIsRefused(t *testing.T) {
	r := newRepo(t)
	r.edit(cladefsd, "  string peer = 2;\n", "  string target_peer = 2;\n")
	r.commit("fields moved")
	status, said := r.check()
	if status != 1 {
		t.Fatalf("status %d: %s", status, said)
	}
	for _, flagged := range []string{
		`cladefs/cladefsd/v1/cladefsd.proto:`,
		`Field "2" with name "target_peer" on message "MigrateEphemeralCellRequest" changed option "json_name" from "peer" to "targetPeer".`,
		"crates/cladefs_proto/proto: breaks a caller of " + r.base + "'s, and no commit since changing it names the user's agreement",
	} {
		if !strings.Contains(said, flagged) {
			t.Errorf("%q not in:\n%s", flagged, said)
		}
	}
}

func TestTheUsersAgreementLetsABreakThrough(t *testing.T) {
	r := newRepo(t)
	r.edit(cladefsd, "  string peer = 2;\n", "  string target_peer = 2;\n")
	r.commit("MigrateCell names its destination\n\nBreaks-format:  hotbed question 512")
	r.commit("something else")
	status, said := r.check()
	if status != 0 {
		t.Fatalf("status %d: %s", status, said)
	}
	agreed := "crates/cladefs_proto/proto: breaks a caller of " + r.base +
		"'s, as the user agreed: Breaks-format:  hotbed question 512\n"
	if !strings.HasSuffix(said, agreed) {
		t.Fatalf("%q not the end of:\n%s", agreed, said)
	}
}

// An agreement named by a commit that leaves the .proto as they are, to break a corpus, lets no
// break of them through.
func TestAnAgreementToAnotherBreakLetsNoneThrough(t *testing.T) {
	r := newRepo(t)
	if err := os.WriteFile(filepath.Join(r.dir, "README.md"), []byte("cladefs\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r.commit("a corpus case changed\n\nBreaks-format: hotbed question 512")
	r.edit(cladefsd, "  string peer = 2;\n", "  string target_peer = 2;\n")
	r.commit("MigrateCell names its destination")
	status, said := r.check()
	if status != 1 || !strings.Contains(said, "no commit since changing it names the user's agreement") {
		t.Fatalf("status %d: %s", status, said)
	}
}

// The peer service is checked by buf breaking too (doc-28, board 10054).
func TestAPeerFieldRenumberedIsRefused(t *testing.T) {
	r := newRepo(t)
	r.edit("cladefs/peer/v1/peer.proto", "  uint64 migration = 1;\n", "  uint64 migration = 999;\n")
	r.commit("peer field renumbered")
	status, said := r.check()
	if status != 1 {
		t.Fatalf("status %d: %s", status, said)
	}
	for _, flagged := range []string{
		`cladefs/peer/v1/peer.proto:`,
		`Previously present field "1" with name "migration" on message "MigratePrepareRequest" was deleted.`,
		"crates/cladefs_proto/proto: breaks a caller of " + r.base + "'s, and no commit since changing it names the user's agreement",
	} {
		if !strings.Contains(said, flagged) {
			t.Errorf("%q not in:\n%s", flagged, said)
		}
	}
}
