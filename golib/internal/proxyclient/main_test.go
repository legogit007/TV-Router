package proxyclient

import (
	"testing"

	"github.com/legogit007/tv-router/golib/internal/leakcheck"
)

// TestMain fails the run if any test leaves a leaked goroutine behind
// (Go 1.27 goroutine leak profile; see internal/leakcheck).
func TestMain(m *testing.M) { leakcheck.Main(m) }
