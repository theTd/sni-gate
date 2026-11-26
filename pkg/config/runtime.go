package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"

	"sni-gate/pkg/atomicfile"
)

// RuntimeSettings holds runtime-overridden gate knobs persisted alongside
// state.json so changes made from the UI survive process restarts.
type RuntimeSettings struct {
	ForceQUICReject *bool   `json:"force_quic_reject,omitempty"`
	IPOnlyAction    *string `json:"ip_only_action,omitempty"`
	UnmatchedAction *string `json:"unmatched_action,omitempty"`
	STUNAction      *string `json:"stun_action,omitempty"`
}

// RuntimePath returns the runtime.json path in the same directory as statePath.
func RuntimePath(statePath string) string {
	return filepath.Join(filepath.Dir(statePath), "runtime.json")
}

// LoadRuntimeSettings reads path. When the file does not exist, it returns
// (zero, false, nil).
func LoadRuntimeSettings(path string) (RuntimeSettings, bool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return RuntimeSettings{}, false, nil
		}
		return RuntimeSettings{}, false, fmt.Errorf("read runtime settings: %w", err)
	}
	var s RuntimeSettings
	if err := json.Unmarshal(raw, &s); err != nil {
		return RuntimeSettings{}, false, fmt.Errorf("parse runtime settings: %w", err)
	}
	return s, true, nil
}

// SaveRuntimeSettings writes s to path atomically as indented JSON.
func SaveRuntimeSettings(path string, s RuntimeSettings) error {
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal runtime settings: %w", err)
	}
	data = append(data, '\n')
	if err := atomicfile.WriteFile(path, data, 0o600); err != nil {
		return fmt.Errorf("write runtime settings: %w", err)
	}
	return nil
}
