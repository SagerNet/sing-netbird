package identity

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"path/filepath"
	"sync"

	"github.com/sagernet/sing-netbird/key"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/service/filemanager"
)

const stateFileName = "netbird.state"

var stateFileAccess sync.Mutex

type state struct {
	ctx  context.Context
	path string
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

func openState(ctx context.Context, directory string) (*state, stateFile, error) {
	s := &state{
		ctx:  ctx,
		path: filepath.Join(directory, stateFileName),
	}
	stateFileAccess.Lock()
	defer stateFileAccess.Unlock()
	file, err := s.readLocked()
	if err != nil {
		return nil, stateFile{}, err
	}
	return s, file, nil
}

func (s *state) readLocked() (stateFile, error) {
	file := stateFile{
		Profiles: make(map[string]profileRecord),
	}
	data, err := filemanager.ReadFile(s.ctx, s.path)
	if err == nil {
		if err = json.Unmarshal(data, &file); err != nil {
			return stateFile{}, E.Cause(err, "decode netbird state")
		}
		if file.Profiles == nil {
			file.Profiles = make(map[string]profileRecord)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return stateFile{}, E.Cause(err, "read netbird state")
	}
	return file, nil
}

func (s *state) update(mutate func(*stateFile)) error {
	stateFileAccess.Lock()
	defer stateFileAccess.Unlock()
	file, err := s.readLocked()
	if err != nil {
		return err
	}
	mutate(&file)
	data, err := json.MarshalIndent(file, "", "  ")
	if err != nil {
		return err
	}
	return filemanager.WriteFileAtomic(s.ctx, s.path, data, 0o600)
}
