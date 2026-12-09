package formatter

import (
	"fmt"
	"io"
)

type Format string

const (
	FormatTerminal Format = "terminal"
	FormatJSON     Format = "json"
	FormatNDJSON   Format = "ndjson"
	FormatMarkdown Format = "markdown"
	FormatSARIF    Format = "sarif"
)

type Config struct {
	Format    Format
	Writer    io.Writer
	Colored   bool
	Pretty    bool
	MaxMemory int
	ToolInfo  ToolInfo
}

func New(cfg Config) (Formatter, error) {
	if cfg.Writer == nil {
		return nil, fmt.Errorf("config.Writer is required")
	}

	switch cfg.Format {
	case FormatTerminal, "":
		return newTerminalFormatter(cfg)
	case FormatJSON:
		return newJSONFormatter(cfg)
	case FormatNDJSON:
		return newNDJSONFormatter(cfg)
	case FormatMarkdown:
		return newMarkdownFormatter(cfg)
	case FormatSARIF:
		return newSARIFFormatter(cfg)
	default:
		return nil, fmt.Errorf("unknown format: %s", cfg.Format)
	}
}
