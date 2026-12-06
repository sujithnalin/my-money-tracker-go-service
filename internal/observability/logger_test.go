package observability

import (
	"log/slog"
	"testing"
)

func TestNewLoggerReadsLogLevel(t *testing.T) {
	t.Setenv("LOG_LEVEL", "debug")
	if !NewLogger().Enabled(t.Context(), slog.LevelDebug) {
		t.Fatal("debug logging is disabled")
	}
	t.Setenv("LOG_LEVEL", "info")
	if NewLogger().Enabled(t.Context(), slog.LevelDebug) {
		t.Fatal("debug logging is enabled at info level")
	}
}
