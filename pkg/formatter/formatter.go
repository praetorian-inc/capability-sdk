package formatter

import (
	"context"
)

type Formatter interface {
	Initialize(ctx context.Context, info ToolInfo) error

	Format(ctx context.Context, finding Finding) error

	Complete(ctx context.Context, summary Summary) error

	Close() error
}

type StreamingFormatter interface {
	Formatter

	Flush() error
}

type BufferedFormatter interface {
	Formatter

	Len() int

	Reset()
}

type ToolInfo struct {
	Name        string
	Version     string
	Description string
	URL         string
}

type Summary struct {
	TotalFindings int
	CriticalCount int
	HighCount     int
	MediumCount   int
	LowCount      int
	InfoCount     int
}
