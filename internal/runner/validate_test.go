package runner

import (
	"slices"
	"testing"

	"github.com/projectdiscovery/gologger"
	"github.com/projectdiscovery/gologger/levels"
	"github.com/projectdiscovery/gologger/writer"
)

type levelRecorder struct{ levels []levels.Level }

func (r *levelRecorder) Write(_ []byte, level levels.Level) { r.levels = append(r.levels, level) }

func TestConfigureOutputShowsWarningsByDefault(t *testing.T) {
	tests := []struct {
		name         string
		options      Options
		wantWarnings bool
		wantDebug    bool
	}{
		{name: "default", options: Options{}, wantWarnings: true},
		{name: "silent", options: Options{Silent: true}},
		{name: "verbose", options: Options{Verbose: true}, wantWarnings: true, wantDebug: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			recorder := &levelRecorder{}
			gologger.DefaultLogger.SetWriter(recorder)
			t.Cleanup(func() {
				gologger.DefaultLogger.SetWriter(writer.NewCLI())
				gologger.DefaultLogger.SetMaxLevel(levels.LevelInfo)
			})

			tt.options.configureOutput()
			gologger.Warning().Msg("warning")
			gologger.Debug().Msg("debug")

			if got := slices.Contains(recorder.levels, levels.LevelWarning); got != tt.wantWarnings {
				t.Errorf("warning printed = %v, want %v", got, tt.wantWarnings)
			}
			if got := slices.Contains(recorder.levels, levels.LevelDebug); got != tt.wantDebug {
				t.Errorf("debug printed = %v, want %v", got, tt.wantDebug)
			}
		})
	}
}
