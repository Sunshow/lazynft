package backend

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/sunshow/lazynft/internal/model"
	"github.com/sunshow/lazynft/internal/parser"
)

// SandboxBackend simulates nftables state in-memory for cross-platform editing (macOS/Windows/Linux),
// offline `.nft` script composition, learning, and pre-deployment verification.
type SandboxBackend struct {
	mu         sync.Mutex
	ruleset    *model.Ruleset
	sourceFile string
	nextHandle int
}

func NewSandboxBackend(initial *model.Ruleset, sourceFile string) *SandboxBackend {
	if initial == nil {
		initial = model.NewDemoRuleset()
	}
	maxH := 100
	for _, t := range initial.Tables {
		if t.Handle > maxH {
			maxH = t.Handle
		}
		for _, s := range t.Sets {
			if s.Handle > maxH {
				maxH = s.Handle
			}
		}
		for _, c := range t.Chains {
			if c.Handle > maxH {
				maxH = c.Handle
			}
			for _, r := range c.Rules {
				if r.Handle > maxH {
					maxH = r.Handle
				}
			}
		}
	}
	return &SandboxBackend{
		ruleset:    initial.Clone(),
		sourceFile: sourceFile,
		nextHandle: maxH + 1,
	}
}

func NewSandboxFromFile(path string) (*SandboxBackend, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("读取文件 %s 失败: %w", path, err)
	}
	content := strings.TrimSpace(string(data))
	var rs *model.Ruleset
	if strings.HasPrefix(content, "{") {
		rs, err = parser.ParseJSON(data)
	} else {
		rs, err = parser.ParseText(content)
	}
	if err != nil {
		return nil, fmt.Errorf("解析文件 %s 失败: %w", path, err)
	}
	return NewSandboxBackend(rs, path), nil
}

func (s *SandboxBackend) Kind() ModeKind         { return ModeSandbox }
func (s *SandboxBackend) UseSudo() bool          { return true } // Show `sudo nft` in copied CLI commands for convenience
func (s *SandboxBackend) SupportsRollback() bool { return false }

func (s *SandboxBackend) Label() string {
	if s.sourceFile != "" {
		return fmt.Sprintf("SANDBOX (%s)", filepath.Base(s.sourceFile))
	}
	return "SANDBOX / 离线编排器"
}

func (s *SandboxBackend) SourceFile() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.sourceFile
}

func (s *SandboxBackend) LoadRuleset(_ context.Context) (*model.Ruleset, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.ruleset.Clone(), nil
}

func (s *SandboxBackend) ValidateCommands(_ context.Context, cmds []string) error {
	s.mu.Lock()
	clone := s.ruleset.Clone()
	nh := s.nextHandle
	s.mu.Unlock()

	for i, cmd := range cmds {
		if err := parser.ApplyCommandToRuleset(clone, cmd, &nh); err != nil {
			return fmt.Errorf("第 %d 条命令预检失败 (%s): %w", i+1, cmd, err)
		}
	}
	return nil
}

func (s *SandboxBackend) ApplyCommands(_ context.Context, cmds []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	clone := s.ruleset.Clone()
	nh := s.nextHandle
	for i, cmd := range cmds {
		if err := parser.ApplyCommandToRuleset(clone, cmd, &nh); err != nil {
			return fmt.Errorf("第 %d 条命令应用失败 (%s): %w", i+1, cmd, err)
		}
	}
	s.ruleset = clone
	s.nextHandle = nh
	return nil
}

func (s *SandboxBackend) ApplyWithRollback(ctx context.Context, cmds []string, _ int) (func() error, error) {
	err := s.ApplyCommands(ctx, cmds)
	return func() error { return nil }, err
}
