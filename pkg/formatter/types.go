package formatter

import (
	"fmt"
	"time"
)

type Finding struct {
	ID     string `json:"id"`
	RuleID string `json:"rule_id"`

	Severity   Severity   `json:"severity"`
	Confidence Confidence `json:"confidence,omitempty"`

	Title       string   `json:"title"`
	Description string   `json:"description"`
	Remediation string   `json:"remediation,omitempty"`
	References  []string `json:"references,omitempty"`

	Location Location `json:"location"`

	Source    string    `json:"source"`
	Timestamp time.Time `json:"timestamp"`

	Metadata map[string]any `json:"metadata,omitempty"`

	Raw any `json:"-"`
}

type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
)

type Confidence string

const (
	ConfidenceHigh   Confidence = "high"
	ConfidenceMedium Confidence = "medium"
	ConfidenceLow    Confidence = "low"
)

type Location struct {
	ResourceARN  string `json:"resource_arn,omitempty"`
	ResourceType string `json:"resource_type,omitempty"`
	Region       string `json:"region,omitempty"`
	AccountID    string `json:"account_id,omitempty"`

	FilePath  string `json:"file_path,omitempty"`
	StartLine int    `json:"start_line,omitempty"`
	EndLine   int    `json:"end_line,omitempty"`
	Column    int    `json:"column,omitempty"`

	Host     string `json:"host,omitempty"`
	Port     int    `json:"port,omitempty"`
	Protocol string `json:"protocol,omitempty"`
	URL      string `json:"url,omitempty"`
}

func (l Location) String() string {
	if l.ResourceARN != "" {
		return l.ResourceARN
	}
	if l.FilePath != "" {
		if l.StartLine > 0 {
			return fmt.Sprintf("%s:%d", l.FilePath, l.StartLine)
		}
		return l.FilePath
	}
	if l.Host != "" {
		if l.Port > 0 {
			return fmt.Sprintf("%s://%s:%d", l.Protocol, l.Host, l.Port)
		}
		return l.Host
	}
	return ""
}
