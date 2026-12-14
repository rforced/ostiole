package store

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"ostiole/internal/audit"
	"ostiole/internal/model"
)

func starter(hostname string) *model.Config {
	return model.Starter(model.StarterOptions{Hostname: hostname, LAN: "eth1", LANAddress: "192.168.1.1/24"})
}

func keeping(hostname string, revisions int) *model.Config {
	cfg := starter(hostname)
	cfg.System.KeepRevisions = revisions
	return cfg
}

func TestSaveLoadAndRevisions(t *testing.T) {
	t.Parallel()
	s := New(t.TempDir())
	if s.Exists() {
		t.Fatal("fresh store should not exist")
	}
	if _, err := s.Load(); !errors.Is(err, ErrNotFound) {
		t.Fatalf("Load on empty store: %v, want ErrNotFound", err)
	}
	if _, err := s.LoadRuleset(); !errors.Is(err, ErrNotFound) {
		t.Fatalf("LoadRuleset on empty store: %v, want ErrNotFound", err)
	}

	rev, err := s.Save(starter("one"), "ruleset-one\n", Author{})
	if err != nil {
		t.Fatal(err)
	}
	if rev != nil {
		t.Errorf("first save archived %v, want nil", rev)
	}
	if !s.Exists() {
		t.Fatal("store should exist after save")
	}

	rev, err = s.Save(starter("two"), "ruleset-two\n", Author{})
	if err != nil {
		t.Fatal(err)
	}
	if rev == nil {
		t.Fatal("second save should archive the first config")
	}

	cfg, err := s.Load()
	if err != nil || cfg.System.Hostname != "two" {
		t.Fatalf("Load = %v, %v", cfg, err)
	}
	rs, err := s.LoadRuleset()
	if err != nil || rs != "ruleset-two\n" {
		t.Fatalf("LoadRuleset = %q, %v", rs, err)
	}

	revs, err := s.Revisions()
	if err != nil || len(revs) != 1 || revs[0].ID != rev.ID {
		t.Fatalf("Revisions = %v, %v", revs, err)
	}
	if time.Since(revs[0].Time) > time.Minute {
		t.Errorf("revision time %v not parsed from id", revs[0].Time)
	}
	old, err := s.LoadRevision(rev.ID)
	if err != nil || old.System.Hostname != "one" {
		t.Fatalf("LoadRevision = %v, %v", old, err)
	}

	// Permissions: config is private.
	info, _ := os.Stat(filepath.Join(s.Dir, ConfigFile))
	if info.Mode().Perm() != 0o600 {
		t.Errorf("config mode = %o, want 600", info.Mode().Perm())
	}
	// No temp files left behind.
	entries, _ := os.ReadDir(s.Dir)
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Errorf("leftover temp file %s", e.Name())
		}
	}
}

// A crash between Save's two renames leaves the ruleset of one save beside
// the configuration of another. Loading that ruleset would run the old
// policy under the new configuration, so it is refused.
func TestLoadRulesetRefusesOneSavedWithAnotherConfiguration(t *testing.T) {
	t.Parallel()
	s := New(t.TempDir())
	if _, err := s.Save(starter("one"), "ruleset-one\n", Author{}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(s.Dir, RulesetFile)
	first, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Save(starter("two"), "ruleset-two\n", Author{}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, first, 0o600); err != nil {
		t.Fatal(err)
	}
	if rs, err := s.LoadRuleset(); !errors.Is(err, ErrStaleRuleset) {
		t.Errorf("LoadRuleset = %q, %v, want ErrStaleRuleset", rs, err)
	}

	// The install's bootstrap carries no note and loads as it is.
	if err := os.WriteFile(path, []byte("table inet ostiole {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if rs, err := s.LoadRuleset(); err != nil || rs != "table inet ostiole {}\n" {
		t.Errorf("LoadRuleset of the bootstrap = %q, %v", rs, err)
	}
}

// A file the release before saved loads as the current version and is left
// as it was: the next save writes the new one, so until then the saved
// ruleset still matches it and a binary put back can still read it.
func TestLoadBringsAnOlderFileUpToDate(t *testing.T) {
	t.Parallel()
	s := New(t.TempDir())
	if err := s.Init(); err != nil {
		t.Fatal(err)
	}
	cfg := starter("gateway")
	cfg.Services.DNS.Resolver = model.ResolverRecursive
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	raw = bytes.Replace(raw, []byte(`"version": `+strconv.Itoa(model.SchemaVersion)), []byte(`"version": 6`), 1)
	raw = bytes.Replace(raw, []byte(`"resolver": "recursive"`), []byte(`"resolver": "validate"`), 1)
	sum := sha256.Sum256(raw)
	for name, data := range map[string][]byte{
		ConfigFile: raw,
		filepath.Join(RevisionsDir, "older.json"): raw,
		RulesetFile: []byte(rulesetNote + hex.EncodeToString(sum[:]) + "\nruleset\n"),
	} {
		if err := os.WriteFile(filepath.Join(s.Dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	for name, load := range map[string]func() (*model.Config, error){
		"config":   s.Load,
		"revision": func() (*model.Config, error) { return s.LoadRevision("older") },
	} {
		got, err := load()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got.Version != model.SchemaVersion || got.Services.DNS.Resolver != model.ResolverRecursive {
			t.Errorf("%s: version %d, resolver %q; want %d, recursive", name, got.Version, got.Services.DNS.Resolver, model.SchemaVersion)
		}
		if err := got.Validate(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if onDisk, _ := os.ReadFile(filepath.Join(s.Dir, ConfigFile)); !bytes.Equal(onDisk, raw) {
		t.Error("loading rewrote the file")
	}
	if rs, err := s.LoadRuleset(); err != nil || rs != "ruleset\n" {
		t.Errorf("LoadRuleset = %q, %v; want the ruleset saved with the file", rs, err)
	}
}

func TestSaveRejectsInvalid(t *testing.T) {
	t.Parallel()
	s := New(t.TempDir())
	if _, err := s.Save(&model.Config{}, "", Author{}); err == nil {
		t.Fatal("expected validation error")
	}
	if s.Exists() {
		t.Fatal("invalid config must not be written")
	}
}

// Only a failure to prune comes after the new state is written, so only it
// is marked: a save that failed on anything earlier, even with the same files
// already in place, is not one that took effect.
func TestOnlyAPruneFailureIsMarkedAsOneAfterTheSaveTookEffect(t *testing.T) {
	t.Parallel()
	s := New(t.TempDir())
	if _, err := s.Save(starter("one"), "rs", Author{By: alice}); err != nil {
		t.Fatal(err)
	}
	// A directory where the records go fails the write of them, as it does
	// for root.
	path := filepath.Join(s.Dir, AppliedFile)
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	_, err := s.Save(starter("one"), "rs", Author{By: alice})
	if err == nil || errors.Is(err, ErrPruneFailed) {
		t.Errorf("Save = %v, want an error that is not ErrPruneFailed", err)
	}
}

func TestPruneKeepsNewest(t *testing.T) {
	t.Parallel()
	s := New(t.TempDir())
	for i := range 6 {
		if _, err := s.Save(keeping("h"+string(rune('a'+i)), 3), "rs", Author{}); err != nil {
			t.Fatal(err)
		}
	}
	revs, err := s.Revisions()
	if err != nil {
		t.Fatal(err)
	}
	if len(revs) != 3 {
		t.Fatalf("kept %d revisions, want 3", len(revs))
	}
	// Newest first: the most recent archive holds hostname "he".
	newest, err := s.LoadRevision(revs[0].ID)
	if err != nil || newest.System.Hostname != "he" {
		t.Fatalf("newest revision = %v, %v", newest, err)
	}
}

// Retention is a setting, so lowering it has to take effect with the apply
// that lowers it rather than only on the one after.
func TestPruneFollowsConfiguredLimit(t *testing.T) {
	t.Parallel()
	s := New(t.TempDir())
	save := func(keep int) {
		t.Helper()
		if _, err := s.Save(keeping("h", keep), "rs", Author{}); err != nil {
			t.Fatal(err)
		}
	}
	for range 6 {
		save(4)
	}
	if revs, err := s.Revisions(); err != nil || len(revs) != 4 {
		t.Fatalf("kept %d revisions, want 4 (%v)", len(revs), err)
	}
	save(2)
	if revs, err := s.Revisions(); err != nil || len(revs) != 2 {
		t.Fatalf("after lowering the limit kept %d revisions, want 2 (%v)", len(revs), err)
	}
}

func TestLoadRevisionRejectsTraversal(t *testing.T) {
	t.Parallel()
	s := New(t.TempDir())
	for _, id := range []string{"", "../config", "a/b", "..", `x\y`} {
		if _, err := s.LoadRevision(id); err == nil {
			t.Errorf("LoadRevision(%q) succeeded", id)
		}
	}
}

func TestLockIsExclusive(t *testing.T) {
	t.Parallel()
	s := New(t.TempDir())
	unlock, err := s.Lock()
	if err != nil {
		t.Fatal(err)
	}
	acquired := make(chan struct{})
	go func() {
		u, err := s.Lock()
		if err == nil {
			u()
		}
		close(acquired)
	}()
	select {
	case <-acquired:
		t.Fatal("second lock acquired while first held")
	case <-time.After(100 * time.Millisecond):
	}
	unlock()
	select {
	case <-acquired:
	case <-time.After(2 * time.Second):
		t.Fatal("second lock never acquired after release")
	}
}

func TestLoadSumIsTheSumOfTheSavedBytes(t *testing.T) {
	t.Parallel()
	s := New(t.TempDir())
	if _, sum, err := s.LoadSum(); !errors.Is(err, ErrNotFound) || sum != NoSum {
		t.Fatalf("LoadSum with nothing saved = %q, %v", sum, err)
	}
	if sum, err := s.Sum(); err != nil || sum != NoSum {
		t.Fatalf("Sum with nothing saved = %q, %v", sum, err)
	}
	for _, hostname := range []string{"first", "second"} {
		if _, err := s.Save(starter(hostname), "ruleset\n", Author{}); err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(filepath.Join(s.Dir, ConfigFile))
		if err != nil {
			t.Fatal(err)
		}
		want := sha256.Sum256(raw)
		cfg, sum, err := s.LoadSum()
		if err != nil || cfg.System.Hostname != hostname || sum != hex.EncodeToString(want[:]) {
			t.Fatalf("LoadSum after saving %s = %q, %q, %v", hostname, cfg.System.Hostname, sum, err)
		}
		if again, err := s.Sum(); err != nil || again != sum {
			t.Errorf("Sum = %q, %v; LoadSum gave %q", again, err, sum)
		}
	}
}

var (
	alice = audit.Actor{Name: "alice", Kind: audit.Account, Role: "admin", Address: "192.0.2.5"}
	bob   = audit.Actor{Name: "bob", Kind: audit.Account, Role: "operator", Address: "192.0.2.6"}
	carol = audit.Actor{Name: "carol", Kind: audit.Shell}
)

func TestEachRevisionNamesWhoAppliedIt(t *testing.T) {
	t.Parallel()
	s := New(t.TempDir())
	if _, err := s.Save(starter("one"), "rs", Author{By: alice}); err != nil {
		t.Fatal(err)
	}
	archived, err := s.Save(starter("two"), "rs", Author{By: bob, ConfirmedBy: &carol})
	if err != nil {
		t.Fatal(err)
	}
	if archived.Applied == nil || archived.Applied.By != alice {
		t.Fatalf("the archived revision says %+v, want alice", archived.Applied)
	}
	revs, err := s.Revisions()
	if err != nil || len(revs) != 1 || revs[0].Applied == nil || revs[0].Applied.By != alice {
		t.Fatalf("Revisions = %+v, %v", revs, err)
	}
	now, err := s.Applied()
	if err != nil {
		t.Fatal(err)
	}
	if now == nil || now.By != bob || now.ConfirmedBy == nil || *now.ConfirmedBy != carol || now.Outside {
		t.Fatalf("the saved configuration says %+v, want bob confirmed by carol", now)
	}
	if !now.Time.After(revs[0].Applied.Time) {
		t.Errorf("applied at %v, before the one it replaced at %v", now.Time, revs[0].Applied.Time)
	}
}

func TestAnEditByHandReadsAsChangedOutside(t *testing.T) {
	t.Parallel()
	s := New(t.TempDir())
	if _, err := s.Save(starter("one"), "rs", Author{By: alice}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(s.Dir, ConfigFile)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, bytes.Replace(raw, []byte(`"one"`), []byte(`"edited"`), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	now, err := s.Applied()
	if err != nil || now == nil || !now.Outside || now.By != (audit.Actor{}) {
		t.Fatalf("after an edit by hand: %+v, %v", now, err)
	}
	archived, err := s.Save(starter("two"), "rs", Author{By: bob})
	if err != nil {
		t.Fatal(err)
	}
	if archived.Applied == nil || !archived.Applied.Outside {
		t.Errorf("the edited revision says %+v, want changed outside", archived.Applied)
	}
	if now, err := s.Applied(); err != nil || now == nil || now.By != bob {
		t.Errorf("after the next save: %+v, %v", now, err)
	}
}

func TestRevisionsFromBeforeTheRecordsNameNobody(t *testing.T) {
	t.Parallel()
	s := New(t.TempDir())
	if _, err := s.Save(starter("one"), "rs", Author{By: alice}); err != nil {
		t.Fatal(err)
	}
	// What a release that kept no records leaves.
	if err := os.Remove(filepath.Join(s.Dir, AppliedFile)); err != nil {
		t.Fatal(err)
	}
	if now, err := s.Applied(); err != nil || now != nil {
		t.Fatalf("with no records: %+v, %v", now, err)
	}
	archived, err := s.Save(starter("two"), "rs", Author{By: bob})
	if err != nil {
		t.Fatal(err)
	}
	if archived.Applied != nil {
		t.Errorf("a revision from before the records says %+v", archived.Applied)
	}
	if now, err := s.Applied(); err != nil || now == nil || now.By != bob {
		t.Errorf("the save after: %+v, %v", now, err)
	}
}

// A crash after the records were written but before config.json leaves the
// configuration before in place: it is still the one its author applied.
func TestASaveCutShortKeepsWhoAppliedWhatIsInPlace(t *testing.T) {
	t.Parallel()
	s := New(t.TempDir())
	if _, err := s.Save(starter("one"), "rs", Author{By: alice}); err != nil {
		t.Fatal(err)
	}
	archived, err := s.Save(starter("two"), "rs", Author{By: bob})
	if err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(filepath.Join(s.Dir, RevisionsDir, archived.ID+".json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.Dir, ConfigFile), before, 0o600); err != nil {
		t.Fatal(err)
	}
	if now, err := s.Applied(); err != nil || now == nil || now.By != alice || now.Outside {
		t.Fatalf("after a save cut short: %+v, %v", now, err)
	}
	next, err := s.Save(starter("three"), "rs", Author{By: carol})
	if err != nil {
		t.Fatal(err)
	}
	if next.Applied == nil || next.Applied.By != alice || next.Applied.Outside {
		t.Errorf("the revision archived after it says %+v, want alice", next.Applied)
	}
}

func TestRecordsGoWithTheirRevisions(t *testing.T) {
	t.Parallel()
	s := New(t.TempDir())
	for i := range 5 {
		if _, err := s.Save(keeping("h"+strconv.Itoa(i), 2), "rs", Author{By: alice}); err != nil {
			t.Fatal(err)
		}
	}
	revs, err := s.Revisions()
	if err != nil || len(revs) != 2 {
		t.Fatalf("Revisions = %v, %v", revs, err)
	}
	raw, err := os.ReadFile(filepath.Join(s.Dir, AppliedFile))
	if err != nil {
		t.Fatal(err)
	}
	var f appliedFile
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Revisions) != 2 || f.Revisions[revs[0].ID] == nil || f.Revisions[revs[1].ID] == nil {
		t.Errorf("records kept for %v, want %s and %s", keys(f.Revisions), revs[0].ID, revs[1].ID)
	}
}

func keys(m map[string]*Applied) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestCommitStampIgnoresRenderedAndChangesOnSave(t *testing.T) {
	t.Parallel()
	s := New(t.TempDir())
	if _, err := s.Save(starter("one"), "rs1", Author{By: alice}); err != nil {
		t.Fatal(err)
	}
	before := s.CommitStamp()
	fullBefore := s.Stamp()
	if err := s.WriteState(RenderedFile, []byte(`{"services":{"a":"b"}}`)); err != nil {
		t.Fatal(err)
	}
	if got := s.CommitStamp(); got != before {
		t.Errorf("CommitStamp changed after writing rendered.json: %q -> %q", before, got)
	}
	if got := s.Stamp(); got == fullBefore {
		t.Error("Stamp did not change after writing rendered.json")
	}
	if _, err := s.Save(starter("second-config"), "rs2", Author{By: bob}); err != nil {
		t.Fatal(err)
	}
	if got := s.CommitStamp(); got == before {
		t.Errorf("CommitStamp did not change after Save: %q", got)
	}
}

func TestSaveMarksUnappliedPreservesCommittedSumAndArchives(t *testing.T) {
	t.Parallel()
	s := New(t.TempDir())
	if _, err := s.Save(starter("committed"), "rs-committed\n", Author{By: alice}); err != nil {
		t.Fatal(err)
	}
	committedSum, err := s.Sum()
	if err != nil {
		t.Fatal(err)
	}
	if f := s.readApplied(); f.Committed != committedSum {
		t.Fatalf("Committed after engine save = %q, want %q", f.Committed, committedSum)
	}

	archived, err := s.Save(starter("from-init"), "rs-init\n", Author{By: carol, Unapplied: true})
	if err != nil {
		t.Fatal(err)
	}
	if archived == nil || archived.Applied == nil || archived.Applied.By != alice || archived.Applied.Unapplied {
		t.Fatalf("archived = %+v, want alice committed", archived)
	}
	now, err := s.Applied()
	if err != nil || now == nil || !now.Unapplied || now.Outside || now.By != carol {
		t.Fatalf("Applied after unapplied save = %+v, %v", now, err)
	}
	if f := s.readApplied(); f.Committed != committedSum {
		t.Fatalf("Committed after unapplied save = %q, want %q preserved", f.Committed, committedSum)
	}

	// A second unapplied save archives the first with Unapplied preserved and keeps Committed.
	archived2, err := s.Save(starter("from-init-2"), "rs-init-2\n", Author{By: carol, Unapplied: true})
	if err != nil {
		t.Fatal(err)
	}
	if archived2 == nil || archived2.Applied == nil || !archived2.Applied.Unapplied {
		t.Fatalf("second archived = %+v, want Unapplied", archived2)
	}
	if f := s.readApplied(); f.Committed != committedSum {
		t.Fatalf("Committed after second unapplied save = %q, want %q", f.Committed, committedSum)
	}

	// A subsequent engine commit updates Committed and clears Unapplied.
	if _, err := s.Save(starter("applied-again"), "rs-applied\n", Author{By: bob}); err != nil {
		t.Fatal(err)
	}
	newSum, err := s.Sum()
	if err != nil {
		t.Fatal(err)
	}
	if now, err := s.Applied(); err != nil || now == nil || now.Unapplied || now.By != bob {
		t.Fatalf("Applied after engine commit = %+v, %v", now, err)
	}
	if f := s.readApplied(); f.Committed != newSum {
		t.Fatalf("Committed after engine commit = %q, want %q", f.Committed, newSum)
	}
}

func TestRefreshAndLoadConfirmedVerifiesHashRemovesStaleAndSkipsUnapplied(t *testing.T) {
	t.Parallel()
	t.Run("verifies hash, migrates older schema, and removes stale copy on write failure", func(t *testing.T) {
		t.Parallel()
		s := New(t.TempDir())
		if _, _, err := s.LoadConfirmed(); !errors.Is(err, ErrNotFound) {
			t.Fatalf("LoadConfirmed on empty store = %v, want ErrNotFound", err)
		}
		if _, err := s.Save(starter("one"), "rs-one\n", Author{By: alice}); err != nil {
			t.Fatal(err)
		}
		if _, _, err := s.LoadConfirmed(); !errors.Is(err, ErrNotFound) {
			t.Fatalf("LoadConfirmed before refresh = %v, want ErrNotFound", err)
		}
		if err := s.RefreshConfirmed(); err != nil {
			t.Fatal(err)
		}
		oneSum, err := s.Sum()
		if err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(filepath.Join(s.Dir, ConfirmedFile))
		if err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("confirmed.json stat = %v, %v; want mode 0600", info, err)
		}
		got, sum, err := s.LoadConfirmed()
		if err != nil || sum != oneSum || got.System.Hostname != "one" {
			t.Fatalf("LoadConfirmed = %v, %q, %v", got, sum, err)
		}

		// Tampered confirmed.json fails hash verification.
		confPath := filepath.Join(s.Dir, ConfirmedFile)
		raw, err := os.ReadFile(confPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(confPath, bytes.Replace(raw, []byte(`"one"`), []byte(`"bad"`), 1), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := s.LoadConfirmed(); !errors.Is(err, ErrNotFound) {
			t.Fatalf("LoadConfirmed on tampered file = %v, want ErrNotFound", err)
		}
		// RefreshConfirmed restores it.
		if err := s.RefreshConfirmed(); err != nil {
			t.Fatal(err)
		}
		if got, sum, err := s.LoadConfirmed(); err != nil || sum != oneSum || got.System.Hostname != "one" {
			t.Fatalf("LoadConfirmed after repair = %v, %q, %v", got, sum, err)
		}

		// Older schema in confirmed.json migrates via parseConfig.
		older := starter("migrated")
		older.Services.DNS.Resolver = model.ResolverRecursive
		oldRaw, err := json.MarshalIndent(older, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		oldRaw = bytes.Replace(oldRaw, []byte(`"version": `+strconv.Itoa(model.SchemaVersion)), []byte(`"version": 6`), 1)
		oldRaw = bytes.Replace(oldRaw, []byte(`"resolver": "recursive"`), []byte(`"resolver": "validate"`), 1)
		oldSum := sumOf(oldRaw)
		if err := os.WriteFile(confPath, oldRaw, 0o600); err != nil {
			t.Fatal(err)
		}
		f := s.readApplied()
		f.Committed = oldSum
		if err := s.writeApplied(f); err != nil {
			t.Fatal(err)
		}
		migrated, gotSum, err := s.LoadConfirmed()
		if err != nil || gotSum != oldSum || migrated.Version != model.SchemaVersion || migrated.Services.DNS.Resolver != model.ResolverRecursive {
			t.Fatalf("LoadConfirmed migrated = %+v, %q, %v", migrated, gotSum, err)
		}

		// Failed write of confirmed.json removes any stale copy and returns error.
		s.writeConfirmed = func(string, []byte, os.FileMode) error { return errors.New("disk full") }
		if err := s.RefreshConfirmed(); err == nil || !strings.Contains(err.Error(), "disk full") {
			t.Fatalf("RefreshConfirmed with failing write = %v, want disk full", err)
		}
		if _, err := os.Stat(confPath); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("stale confirmed.json was not removed on write failure: %v", err)
		}
		s.writeConfirmed = nil
	})

	t.Run("repairs mismatched Committed after split save and skips unapplied, outside, and legacy-stale", func(t *testing.T) {
		t.Parallel()
		s := New(t.TempDir())
		if _, err := s.Save(starter("one"), "rs-one\n", Author{By: alice}); err != nil {
			t.Fatal(err)
		}
		if err := s.RefreshConfirmed(); err != nil {
			t.Fatal(err)
		}
		oneSum, _ := s.Sum()

		// Split save: applied.json and ruleset.nft advanced to "two", config.json stayed at "one".
		archived, err := s.Save(starter("two"), "rs-two\n", Author{By: bob})
		if err != nil {
			t.Fatal(err)
		}
		prevBytes, err := os.ReadFile(filepath.Join(s.Dir, RevisionsDir, archived.ID+".json"))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(s.Dir, ConfigFile), prevBytes, 0o600); err != nil {
			t.Fatal(err)
		}
		// Before repair, Committed holds "two"'s sum while confirmed.json holds "one".
		if _, _, err := s.LoadConfirmed(); !errors.Is(err, ErrNotFound) {
			t.Fatalf("LoadConfirmed before split-save repair = %v, want ErrNotFound", err)
		}
		if err := s.RefreshConfirmed(); err != nil {
			t.Fatal(err)
		}
		if got, sum, err := s.LoadConfirmed(); err != nil || sum != oneSum || got.System.Hostname != "one" {
			t.Fatalf("LoadConfirmed after split-save repair = %v, %q, %v", got, sum, err)
		}

		// Unapplied store: RefreshConfirmed does not overwrite confirmed.json.
		if _, err := s.Save(starter("init-cfg"), "rs-init\n", Author{By: carol, Unapplied: true}); err != nil {
			t.Fatal(err)
		}
		if err := s.RefreshConfirmed(); err != nil {
			t.Fatal(err)
		}
		if got, sum, err := s.LoadConfirmed(); err != nil || sum != oneSum || got.System.Hostname != "one" {
			t.Fatalf("LoadConfirmed after unapplied refresh = %v, %q, %v", got, sum, err)
		}

		// Outside (hand-edited) store: RefreshConfirmed does not overwrite confirmed.json.
		cfgPath := filepath.Join(s.Dir, ConfigFile)
		raw, _ := os.ReadFile(cfgPath)
		if err := os.WriteFile(cfgPath, bytes.Replace(raw, []byte(`"init-cfg"`), []byte(`"hand-edit"`), 1), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := s.RefreshConfirmed(); err != nil {
			t.Fatal(err)
		}
		if got, sum, err := s.LoadConfirmed(); err != nil || sum != oneSum || got.System.Hostname != "one" {
			t.Fatalf("LoadConfirmed after outside refresh = %v, %q, %v", got, sum, err)
		}

		// Legacy-stale store (no applied.json, ruleset note != config.json): never seeds.
		legacy := New(t.TempDir())
		if _, err := legacy.Save(starter("leg"), "rs-leg\n", Author{By: alice}); err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(filepath.Join(legacy.Dir, AppliedFile)); err != nil {
			t.Fatal(err)
		}
		legPath := filepath.Join(legacy.Dir, ConfigFile)
		legRaw, _ := os.ReadFile(legPath)
		if err := os.WriteFile(legPath, bytes.Replace(legRaw, []byte(`"leg"`), []byte(`"edited"`), 1), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := legacy.RefreshConfirmed(); err != nil {
			t.Fatal(err)
		}
		if _, _, err := legacy.LoadConfirmed(); !errors.Is(err, ErrNotFound) {
			t.Fatalf("legacy-stale store seeded confirmed.json: %v", err)
		}
	})
}

func TestRulesetMatchesConfigAndLoadRulesetFor(t *testing.T) {
	t.Parallel()
	s := New(t.TempDir())
	if err := s.RulesetMatchesConfig(); !errors.Is(err, ErrNotFound) {
		t.Fatalf("RulesetMatchesConfig on empty store = %v, want ErrNotFound", err)
	}
	if _, err := s.LoadRulesetFor("abc"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("LoadRulesetFor on empty store = %v, want ErrNotFound", err)
	}

	if _, err := s.Save(starter("one"), "table inet ostiole { # one }\n", Author{By: alice}); err != nil {
		t.Fatal(err)
	}
	oneSum, _ := s.Sum()
	if err := s.RulesetMatchesConfig(); err != nil {
		t.Fatalf("RulesetMatchesConfig matched = %v", err)
	}
	if rs, err := s.LoadRulesetFor(oneSum); err != nil || rs != "table inet ostiole { # one }\n" {
		t.Fatalf("LoadRulesetFor(oneSum) = %q, %v", rs, err)
	}
	if _, err := s.LoadRulesetFor("wrong-sum"); !errors.Is(err, ErrStaleRuleset) {
		t.Fatalf("LoadRulesetFor(wrong) = %v, want ErrStaleRuleset", err)
	}

	// After hand-editing config.json, RulesetMatchesConfig reports stale,
	// while LoadRulesetFor(oneSum) still returns the saved ruleset.
	cfgPath := filepath.Join(s.Dir, ConfigFile)
	raw, _ := os.ReadFile(cfgPath)
	if err := os.WriteFile(cfgPath, bytes.Replace(raw, []byte(`"one"`), []byte(`"edited"`), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.RulesetMatchesConfig(); !errors.Is(err, ErrStaleRuleset) {
		t.Fatalf("RulesetMatchesConfig after edit = %v, want ErrStaleRuleset", err)
	}
	if rs, err := s.LoadRulesetFor(oneSum); err != nil || rs != "table inet ostiole { # one }\n" {
		t.Fatalf("LoadRulesetFor(oneSum) after hand edit = %q, %v", rs, err)
	}

	// Un-noted legacy/bootstrap ruleset: RulesetMatchesConfig is nil, LoadRulesetFor is ErrStaleRuleset.
	if err := os.WriteFile(filepath.Join(s.Dir, RulesetFile), []byte("table inet ostiole {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.RulesetMatchesConfig(); err != nil {
		t.Fatalf("RulesetMatchesConfig on un-noted ruleset = %v, want nil", err)
	}
	if _, err := s.LoadRulesetFor(oneSum); !errors.Is(err, ErrStaleRuleset) {
		t.Fatalf("LoadRulesetFor on un-noted ruleset = %v, want ErrStaleRuleset", err)
	}
}

func TestAppliedDistinguishesUnappliedOutsideAndCrashSplit(t *testing.T) {
	t.Parallel()
	s := New(t.TempDir())

	// Empty store.
	if a, err := s.Applied(); err != nil || a != nil {
		t.Fatalf("empty store Applied = %+v, %v", a, err)
	}

	// First init.
	if _, err := s.Save(starter("init-1"), "rs-1\n", Author{By: carol, Unapplied: true}); err != nil {
		t.Fatal(err)
	}
	if a, err := s.Applied(); err != nil || a == nil || !a.Unapplied || a.Outside {
		t.Fatalf("after init: %+v, %v", a, err)
	}

	// Engine commit clears Unapplied.
	if _, err := s.Save(starter("committed"), "rs-c\n", Author{By: alice}); err != nil {
		t.Fatal(err)
	}
	if a, err := s.Applied(); err != nil || a == nil || a.Unapplied || a.Outside || a.By != alice {
		t.Fatalf("after commit: %+v, %v", a, err)
	}

	// init --force marks Unapplied again.
	if _, err := s.Save(starter("init-force"), "rs-f\n", Author{By: carol, Unapplied: true}); err != nil {
		t.Fatal(err)
	}
	if a, err := s.Applied(); err != nil || a == nil || !a.Unapplied || a.Outside {
		t.Fatalf("after init --force: %+v, %v", a, err)
	}

	// Hand edit reads as Outside (not Unapplied).
	cfgPath := filepath.Join(s.Dir, ConfigFile)
	raw, _ := os.ReadFile(cfgPath)
	if err := os.WriteFile(cfgPath, bytes.Replace(raw, []byte(`"init-force"`), []byte(`"hand"`), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	if a, err := s.Applied(); err != nil || a == nil || !a.Outside || a.Unapplied {
		t.Fatalf("after hand edit: %+v, %v", a, err)
	}

	// Crash-split save: commit "one", then save "two" with config.json still holding "one".
	split := New(t.TempDir())
	if _, err := split.Save(starter("one"), "rs-1\n", Author{By: alice}); err != nil {
		t.Fatal(err)
	}
	archived, err := split.Save(starter("two"), "rs-2\n", Author{By: bob})
	if err != nil {
		t.Fatal(err)
	}
	oneRaw, _ := os.ReadFile(filepath.Join(split.Dir, RevisionsDir, archived.ID+".json"))
	if err := os.WriteFile(filepath.Join(split.Dir, ConfigFile), oneRaw, 0o600); err != nil {
		t.Fatal(err)
	}
	if a, err := split.Applied(); err != nil || a == nil || a.Outside || a.Unapplied || a.By != alice {
		t.Fatalf("crash-split save: %+v, %v", a, err)
	}

	// Legacy store (no applied.json): Applied() returns nil.
	if err := os.Remove(filepath.Join(split.Dir, AppliedFile)); err != nil {
		t.Fatal(err)
	}
	if a, err := split.Applied(); err != nil || a != nil {
		t.Fatalf("legacy store Applied = %+v, %v", a, err)
	}
}

func TestLoadConfirmedForAndSaveRestoresAppliedOnWriteFailure(t *testing.T) {
	t.Parallel()
	s := New(t.TempDir())
	if _, err := s.Save(starter("committed"), "rs-committed\n", Author{By: alice}); err != nil {
		t.Fatal(err)
	}
	if err := s.RefreshConfirmed(); err != nil {
		t.Fatal(err)
	}
	committedSum, err := s.Sum()
	if err != nil {
		t.Fatal(err)
	}

	// Simulate an unapplied init --force followed by a Save whose ruleset write fails.
	if _, err := s.Save(starter("from-init"), "rs-init\n", Author{By: carol, Unapplied: true}); err != nil {
		t.Fatal(err)
	}
	rsPath := filepath.Join(s.Dir, RulesetFile)
	if err := os.Remove(rsPath); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(rsPath, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rsPath, "blocker"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Save(starter("failed-commit"), "rs-new\n", Author{By: bob}); err == nil {
		t.Fatal("Save succeeded despite non-empty directory at ruleset.nft")
	}
	// Save restored Current and Committed while keeping the archived revision's author record.
	if f := s.readApplied(); f.Committed != committedSum {
		t.Errorf("Committed after failed Save = %q, want %q restored", f.Committed, committedSum)
	}
	if got, sum, err := s.LoadConfirmed(); err != nil || sum != committedSum || got.System.Hostname != "committed" {
		t.Errorf("LoadConfirmed after failed Save = %v, %q, %v", got, sum, err)
	}
	revs, err := s.Revisions()
	if err != nil || len(revs) < 2 {
		t.Fatalf("Revisions after failed Save = %v, %v; want at least 2", revs, err)
	}
	if revs[0].Applied == nil || revs[0].Applied.By != carol || !revs[0].Applied.Unapplied {
		t.Errorf("archived revision after failed Save lost author record: %+v", revs[0].Applied)
	}

	// LoadConfirmedFor verifies bytes against the given sum even if Committed moved (crash case).
	f := s.readApplied()
	f.Committed = "different-sum"
	if err := s.writeApplied(f); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.LoadConfirmed(); !errors.Is(err, ErrNotFound) {
		t.Fatalf("LoadConfirmed with moved Committed = %v, want ErrNotFound", err)
	}
	if got, err := s.LoadConfirmedFor(committedSum); err != nil || got.System.Hostname != "committed" {
		t.Errorf("LoadConfirmedFor(committedSum) = %v, %v", got, err)
	}
	if _, err := s.LoadConfirmedFor("wrong-sum"); !errors.Is(err, ErrNotFound) {
		t.Errorf("LoadConfirmedFor(wrong) = %v, want ErrNotFound", err)
	}
	if err := s.RepointCommitted("wrong-sum"); err != nil {
		t.Fatal(err)
	}
	if f := s.readApplied(); f.Committed != "different-sum" {
		t.Errorf("RepointCommitted(wrong) changed Committed to %q", f.Committed)
	}
	if err := s.RepointCommitted(committedSum); err != nil {
		t.Fatal(err)
	}
	if got, sum, err := s.LoadConfirmed(); err != nil || sum != committedSum || got.System.Hostname != "committed" {
		t.Errorf("LoadConfirmed after RepointCommitted = %v, %q, %v", got, sum, err)
	}
}

func TestStampChangesWithConfirmedFile(t *testing.T) {
	t.Parallel()
	s := New(t.TempDir())
	if _, err := s.Save(starter("one"), "rs-1\n", Author{By: alice}); err != nil {
		t.Fatal(err)
	}
	before := s.Stamp()
	if err := s.RefreshConfirmed(); err != nil {
		t.Fatal(err)
	}
	withCopy := s.Stamp()
	if withCopy == before {
		t.Errorf("Stamp did not change when confirmed.json was written: %q", withCopy)
	}
	if err := os.Remove(filepath.Join(s.Dir, ConfirmedFile)); err != nil {
		t.Fatal(err)
	}
	if after := s.Stamp(); after == withCopy {
		t.Errorf("Stamp did not change when confirmed.json was removed: %q", after)
	}
}

func TestHasConfirmedChecksHashWithoutParsing(t *testing.T) {
	t.Parallel()
	s := New(t.TempDir())
	if s.HasConfirmed() {
		t.Fatal("empty store reported HasConfirmed")
	}
	if _, err := s.Save(starter("committed"), "rs-1\n", Author{By: alice}); err != nil {
		t.Fatal(err)
	}
	if s.HasConfirmed() {
		t.Fatal("store without confirmed.json reported HasConfirmed")
	}
	if err := s.RefreshConfirmed(); err != nil {
		t.Fatal(err)
	}
	if !s.HasConfirmed() {
		t.Fatal("store with verified confirmed.json reported HasConfirmed = false")
	}
	// Corrupt bytes mismatch committed hash.
	if err := os.WriteFile(filepath.Join(s.Dir, ConfirmedFile), []byte("corrupt"), 0o600); err != nil {
		t.Fatal(err)
	}
	if s.HasConfirmed() {
		t.Fatal("mismatched confirmed.json reported HasConfirmed = true")
	}
	// Hash-only check succeeds without parsing JSON when committed matches raw bytes.
	f := s.readApplied()
	f.Committed = sumOf([]byte("not-json"))
	if err := s.writeApplied(f); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(s.Dir, ConfirmedFile), []byte("not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !s.HasConfirmed() {
		t.Fatal("matching hash reported HasConfirmed = false")
	}
}
