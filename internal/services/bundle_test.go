package services

import (
	"context"
	"errors"
	"reflect"
	"testing"

	"ostiole/internal/model"
	"ostiole/internal/network"
)

// plain is a backend with no Committed.
type plain struct{ name string }

func (p plain) Name() string                              { return p.name }
func (plain) Render(*model.Config) (network.Files, error) { return network.Files{}, nil }
func (plain) Snapshot() (network.Files, error)            { return network.Files{}, nil }
func (plain) Apply(context.Context, network.Files) error  { return nil }

// listening is a backend that wants to hear of commits, and notes them.
type listening struct {
	plain
	err  error
	told []network.Files
	at   []network.Commit
	post []network.Files
}

func (l *listening) Committed(before, after network.Files, c network.Commit) error {
	l.told, l.post, l.at = append(l.told, before), append(l.post, after), append(l.at, c)
	return l.err
}

func hears(name string) *listening { return &listening{plain: plain{name: name}} }

func TestBundleTellsEachBackendOnlyItsOwnFilesOfACommit(t *testing.T) {
	t.Parallel()
	a, c := hears("a"), hears("c")
	b := NewBundleOf(a, plain{name: "b"}, c)
	before := network.Files{"a/one": "1", "b/two": "2", "c/three": "3"}
	after := network.Files{"a/one": "1", "c/three": "33", "c/four": "4"}
	commit := network.Commit{Sum: "abc", By: "alice"}
	if err := b.Committed(before, after, commit); err != nil {
		t.Fatal(err)
	}
	if want := (network.Files{"one": "1"}); !reflect.DeepEqual(a.told[0], want) || !reflect.DeepEqual(a.post[0], want) {
		t.Errorf("a was told %v and %v", a.told[0], a.post[0])
	}
	if want := (network.Files{"three": "3"}); !reflect.DeepEqual(c.told[0], want) {
		t.Errorf("c was told before %v, want %v", c.told[0], want)
	}
	if want := (network.Files{"three": "33", "four": "4"}); !reflect.DeepEqual(c.post[0], want) {
		t.Errorf("c was told after %v, want %v", c.post[0], want)
	}
	if a.at[0] != commit || c.at[0] != commit {
		t.Errorf("the commit changed on the way: %+v %+v", a.at[0], c.at[0])
	}
}

func TestBundleTellsEveryBackendBeforeReturningTheFirstError(t *testing.T) {
	t.Parallel()
	first, second := errors.New("first"), errors.New("second")
	a, b, c := hears("a"), hears("b"), hears("c")
	a.err, b.err = first, second
	err := NewBundleOf(a, b, c).Committed(network.Files{}, network.Files{}, network.Commit{})
	if !errors.Is(err, first) || errors.Is(err, second) {
		t.Errorf("err = %v, want the first backend's", err)
	}
	if len(a.told) != 1 || len(b.told) != 1 || len(c.told) != 1 {
		t.Errorf("told %d, %d and %d times, want once each", len(a.told), len(b.told), len(c.told))
	}
}
