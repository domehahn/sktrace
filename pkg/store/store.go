package store

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/domehahn/sktrace/pkg/trace"
)

type Store struct {
	mu       sync.RWMutex
	filePath string
	memory   []*trace.Span
}

func NewStore(filePath string) (*Store, error) {
	if filePath != "" {
		dir := filepath.Dir(filePath)
		if err := os.MkdirAll(dir, 0755); err != nil {
			return nil, fmt.Errorf("failed to create directory for store: %w", err)
		}
	}
	s := &Store{
		filePath: filePath,
		memory:   make([]*trace.Span, 0),
	}
	if filePath != "" {
		if err := s.load(); err != nil && !os.IsNotExist(err) {
			return nil, fmt.Errorf("failed to load existing store: %w", err)
		}
	}
	return s, nil
}

func (s *Store) Save(span *trace.Span) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.memory = append(s.memory, span)
	if s.filePath == "" {
		return nil
	}

	f, err := os.OpenFile(s.filePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		return err
	}
	defer f.Close()

	data, err := json.Marshal(span)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	_, err = f.Write(data)
	return err
}

func (s *Store) List(skillDigest string) []*trace.Span {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if skillDigest == "" {
		res := make([]*trace.Span, len(s.memory))
		copy(res, s.memory)
		return res
	}

	var res []*trace.Span
	for _, span := range s.memory {
		if span.SkillDigest == skillDigest {
			res = append(res, span)
		}
	}
	return res
}

func (s *Store) load() error {
	f, err := os.Open(s.filePath)
	if err != nil {
		return err
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		var span trace.Span
		if err := json.Unmarshal(line, &span); err == nil {
			s.memory = append(s.memory, &span)
		}
	}
	return scanner.Err()
}
