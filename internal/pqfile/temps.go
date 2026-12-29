package pqfile

import (
	"os"
	"os/signal"
	"sync"
)

type trackedPath struct {
	reservation bool
	partial     bool
	info        os.FileInfo
	file        *os.File
}

var (
	tempMu      sync.Mutex
	tempPaths   = map[string]trackedPath{}
	cleanupOnce sync.Once
	holdMu      sync.Mutex
	holdCount   int
	holdPending bool
)

// TrackTemp records a plaintext or key temp path so it can be removed on interrupt.
func TrackTemp(path string) {
	if path == "" {
		return
	}
	tempMu.Lock()
	tempPaths[path] = trackedPath{}
	tempMu.Unlock()
}

// TrackOpen records a temp path and its open handle. Interrupt cleanup closes
// the handle before deleting the path, which Windows requires.
func TrackOpen(path string, file *os.File) {
	if path == "" {
		return
	}
	tempMu.Lock()
	tempPaths[path] = trackedPath{file: file}
	tempMu.Unlock()
}

// TrackReservation records a folder reservation. Cleanup removes it only if it
// is still the same empty directory this run created.
func TrackReservation(path string, info os.FileInfo) {
	if path == "" {
		return
	}
	tempMu.Lock()
	tempPaths[path] = trackedPath{reservation: true, info: info}
	tempMu.Unlock()
}

// TrackPartial records a destination created by the no-hard-link fallback.
// The open file is kept so cleanup can confirm the path still names that file
// even if the filesystem reused its identifier after a replacement.
func TrackPartial(path string, file *os.File, info os.FileInfo) {
	if path == "" {
		return
	}
	tempMu.Lock()
	tempPaths[path] = trackedPath{partial: true, info: info, file: file}
	tempMu.Unlock()
}

// UntrackTemp forgets a temp path after it has been renamed or removed.
func UntrackTemp(path string) {
	tempMu.Lock()
	delete(tempPaths, path)
	tempMu.Unlock()
}

// HoldTempCleanup delays interrupt cleanup until the matching release, so a
// reservation can be tracked immediately after it is created.
func HoldTempCleanup() {
	holdMu.Lock()
	holdCount++
	holdMu.Unlock()
}

// ReleaseTempCleanup ends a hold and runs any interrupt cleanup that arrived
// while the hold was active.
func ReleaseTempCleanup() {
	holdMu.Lock()
	holdCount--
	run := holdCount == 0 && holdPending
	if run {
		holdPending = false
	}
	holdMu.Unlock()
	if run {
		CleanupTemps()
		os.Exit(1)
	}
}

// CleanupTemps removes tracked temp files. A folder reservation or partial
// destination is removed only if it is still the path this run created.
func CleanupTemps() {
	tempMu.Lock()
	paths := make(map[string]trackedPath, len(tempPaths))
	for p, info := range tempPaths {
		paths[p] = info
	}
	tempPaths = map[string]trackedPath{}
	tempMu.Unlock()
	for p, tracked := range paths {
		switch {
		case tracked.reservation:
			if tracked.info != nil && sameEmptyDir(p, tracked.info) {
				_ = os.Remove(p)
			} else if tracked.info == nil && emptyDir(p) {
				_ = os.Remove(p)
			}
		case tracked.partial:
			owned := samePartial(p, tracked)
			closeTracked(tracked)
			if owned {
				_ = os.Remove(p)
			}
		default:
			closeTracked(tracked)
			_ = os.RemoveAll(p)
		}
	}
}

func closeTracked(tracked trackedPath) {
	if tracked.file != nil {
		_ = tracked.file.Close()
	}
}

func emptyDir(path string) bool {
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return false
	}
	entries, err := os.ReadDir(path)
	return err == nil && len(entries) == 0
}

func samePartial(path string, tracked trackedPath) bool {
	if tracked.file != nil {
		created, err := tracked.file.Stat()
		if err != nil {
			return false
		}
		return sameTrackedFile(path, created)
	}
	if tracked.info == nil {
		return false
	}
	info, err := os.Lstat(path)
	if err != nil || !sameTrackedFile(path, tracked.info) {
		return false
	}
	// A closed handle can let Windows reuse the file identifier. Size and
	// modification time distinguish a later replacement.
	return info.Size() == tracked.info.Size() && info.ModTime().Equal(tracked.info.ModTime())
}

func sameTrackedFile(path string, created os.FileInfo) bool {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() {
		return false
	}
	return os.SameFile(created, info)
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
			holdMu.Lock()
			if holdCount > 0 {
				holdPending = true
				holdMu.Unlock()
				return
			}
			holdMu.Unlock()
			CleanupTemps()
			os.Exit(1)
		}()
	})
}
