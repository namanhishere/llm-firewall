package config

import (
	"log"
	"sync/atomic"

	"github.com/fsnotify/fsnotify"
)

// Watch monitors the config file at path for changes. When the file is modified,
// it reloads the configuration and atomically swaps the value in current.
// This function blocks until the watcher encounters an unrecoverable error or
// the file is removed/deleted.
func Watch(path string, current *atomic.Value) error {
	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		return err
	}
	defer watcher.Close()

	if err := watcher.Add(path); err != nil {
		return err
	}

	for {
		select {
		case event, ok := <-watcher.Events:
			if !ok {
				return nil
			}
			// Respond to both Write and Create events to handle editors that
			// use atomic saves (rename + create) or in-place writes.
			if event.Has(fsnotify.Write) || event.Has(fsnotify.Create) {
				cfg, err := Load(path)
				if err != nil {
					log.Printf("config reload failed: %v (keeping previous config)", err)
					continue
				}
				current.Store(cfg)
				log.Printf("config reloaded from %s", path)
			}
		case err, ok := <-watcher.Errors:
			if !ok {
				return nil
			}
			log.Printf("config watcher error: %v", err)
			return err
		}
	}
}
