package command

import (
	"context"
	"strings"
	"testing"

	"github.com/gyrel/sandboxes-cli/internal/version"
)

func TestBournRootName(t *testing.T) {
	if rootCommandUse != "bourn" {
		t.Fatalf("root command Use = %q, want %q", rootCommandUse, "bourn")
	}
	runner, out, stderr := runTestRunner(t, versionFakeClient{}, "")
	if code := runner.Run(context.Background(), []string{"--help"}); code != 0 {
		t.Fatalf("help exit=%d stdout=%q stderr=%q", code, out.String(), stderr.String())
	}
	if !strings.Contains(out.String(), "Usage:\n  bourn COMMAND") {
		t.Fatalf("root help does not use the canonical name: %q", out.String())
	}
	if strings.Contains(out.String(), legacyCommandName) {
		t.Fatalf("root help still shows the legacy name: %q", out.String())
	}
}

func TestRsbxDeprecationNotice(t *testing.T) {
	wantNotice := legacyDeprecationNotice + "\n"

	t.Run("rsbx warns and executes", func(t *testing.T) {
		runner, out, stderr := runTestRunner(t, versionFakeClient{}, "")
		runner.Argv0 = "/usr/local/bin/rsbx"
		if code := runner.Run(context.Background(), []string{"version"}); code != 0 {
			t.Fatalf("exit=%d stdout=%q stderr=%q", code, out.String(), stderr.String())
		}
		if stderr.String() != wantNotice {
			t.Fatalf("stderr = %q, want exactly %q", stderr.String(), wantNotice)
		}
		if !strings.Contains(out.String(), "bourn version v"+version.Version) {
			t.Fatalf("version did not execute under the alias: %q", out.String())
		}
	})

	t.Run("notice stays once across nested help dispatch", func(t *testing.T) {
		runner, _, stderr := runTestRunner(t, versionFakeClient{}, "")
		runner.Argv0 = "rsbx"
		if code := runner.Run(context.Background(), []string{"help", "version"}); code != 0 {
			t.Fatalf("exit=%d stderr=%q", code, stderr.String())
		}
		if stderr.String() != wantNotice {
			t.Fatalf("stderr = %q, want exactly one notice %q", stderr.String(), wantNotice)
		}
	})

	t.Run("bourn is silent", func(t *testing.T) {
		runner, _, stderr := runTestRunner(t, versionFakeClient{}, "")
		runner.Argv0 = "/usr/local/bin/bourn"
		if code := runner.Run(context.Background(), []string{"version"}); code != 0 {
			t.Fatalf("exit=%d stderr=%q", code, stderr.String())
		}
		if stderr.Len() != 0 {
			t.Fatalf("stderr = %q, want empty", stderr.String())
		}
	})
}

func TestVersionCommandUsesBourn(t *testing.T) {
	runner, out, stderr := runTestRunner(t, versionFakeClient{}, "")
	runner.Argv0 = "bourn"
	if code := runner.Run(context.Background(), []string{"version"}); code != 0 {
		t.Fatalf("exit=%d stdout=%q stderr=%q", code, out.String(), stderr.String())
	}
	want := "bourn version v" + version.Version
	if !strings.HasPrefix(out.String(), want) {
		t.Fatalf("version output = %q, want prefix %q", out.String(), want)
	}
	if strings.Contains(out.String(), legacyCommandName+" version") {
		t.Fatalf("version output still uses the legacy name: %q", out.String())
	}
}
