package identity

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"maps"
	"path/filepath"

	"github.com/sagernet/sing-netbird/key"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/service/filemanager"
)

const stateFileName = "netbird.state"

type state struct {
	ctx  context.Context
	path string
	file stateFile
}

type stateFile struct {
	Profiles map[string]profileRecord `json:"profiles"`
}

type profileRecord struct {
	ManagementURL string          `json:"management_url"`
	PrivateKey    key.Private     `json:"private_key,omitzero"`
	AuthKey       key.AuthPrivate `json:"auth_key,omitzero"`
	Registered    bool            `json:"registered,omitempty"`
	Email         string          `json:"email,omitempty"`
}

func openState(ctx context.Context, directory string) (*state, error) {
	s := &state{
		ctx:  ctx,
		path: filepath.Join(directory, stateFileName),
	}
	data, err := filemanager.ReadFile(ctx, s.path)
	if err == nil {
		if err = json.Unmarshal(data, &s.file); err != nil {
			return nil, E.Cause(err, "decode netbird state")
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, E.Cause(err, "read netbird state")
	}
	if s.file.Profiles == nil {
		s.file.Profiles = make(map[string]profileRecord)
	}
	return s, nil
}

func (s *state) save(record profileRecord) error {
	file := stateFile{Profiles: maps.Clone(s.file.Profiles)}
	if record.Registered {
		file.Profiles[record.ManagementURL] = record
	} else {
		delete(file.Profiles, record.ManagementURL)
	}
	data, err := json.MarshalIndent(file, "", "  ")
	if err != nil {
		return err
	}
	err = filemanager.WriteFileAtomic(s.ctx, s.path, data, 0o600)
	if err != nil {
		return err
	}
	s.file = file
	return nil
}
