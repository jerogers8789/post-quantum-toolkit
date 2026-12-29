package pqfile

import (
	"os"
	"os/signal"
	"sync"
)

var (
	tempMu      sync.Mutex
	tempPaths   = map[string]struct{}{}
	cleanupOnce sync.Once
)

// TrackTemp records a plaintext or key temp path so it can be removed on interrupt.
func TrackTemp(path string) {
	if path == "" {
		return
	}
	tempMu.Lock()
	tempPaths[path] = struct{}{}
	tempMu.Unlock()
}

// UntrackTemp forgets a temp path after it has been renamed or removed.
func UntrackTemp(path string) {
	tempMu.Lock()
	delete(tempPaths, path)
	tempMu.Unlock()
}

// CleanupTemps removes every tracked temp file or directory.
func CleanupTemps() {
	tempMu.Lock()
	paths := make([]string, 0, len(tempPaths))
	for p := range tempPaths {
		paths = append(paths, p)
	}
	tempPaths = map[string]struct{}{}
	tempMu.Unlock()
	for _, p := range paths {
		_ = os.RemoveAll(p)
	}
}

// InstallTempCleanup removes tracked temp files if the process is interrupted.
func InstallTempCleanup() {
	cleanupOnce.Do(func() {
		ch := make(chan os.Signal, 1)
		var sigs []os.Signal
		for _, sig := range interruptSignals() {
			if signal.Ignored(sig) {
				continue
			}
			sigs = append(sigs, sig)
		}
		if len(sigs) == 0 {
			return
		}
		signal.Notify(ch, sigs...)
		go func() {
			<-ch
			CleanupTemps()
			os.Exit(1)
		}()
	})
}
