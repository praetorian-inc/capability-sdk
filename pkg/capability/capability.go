package capability

import (
	"strconv"
	"time"
)

type ExecutionContext struct {
	Manual bool

	Full bool

	Parameters Parameters

	Metrics Metrics

	Cache Cache
}

type Cache interface {
	Call(ttl int64, similarityHash uint64, fn func() ([]byte, error), partitionKeys []string, contentKeys ...string) ([]byte, error)
}

type Metrics struct {
	increment func(key string, delta int)
}

func NewMetrics(fn func(key string, delta int)) Metrics {
	return Metrics{increment: fn}
}

func (m Metrics) IncrementMetric(key string, delta int) {
	if m.increment != nil {
		m.increment(key, delta)
	}
}

type Parameter struct {
	Name string

	Description string

	Type string

	Required bool

	Default string

	Options []string

	Value string
}

type Parameters []Parameter

func (p Parameters) resolve(name string) (string, bool) {
	for _, param := range p {
		if param.Name == name {
			if param.Value != "" {
				return param.Value, true
			}
			if param.Default != "" {
				return param.Default, true
			}
			return "", false
		}
	}
	return "", false
}

func (p Parameters) GetString(name string) (string, bool) {
	return p.resolve(name)
}

func (p Parameters) GetInt(name string) (int, bool) {
	s, ok := p.resolve(name)
	if !ok {
		return 0, false
	}
	v, err := strconv.Atoi(s)
	if err != nil {
		return 0, false
	}
	return v, true
}

func (p Parameters) GetBool(name string) (bool, bool) {
	s, ok := p.resolve(name)
	if !ok {
		return false, false
	}
	v, err := strconv.ParseBool(s)
	if err != nil {
		return false, false
	}
	return v, true
}

func (p Parameters) GetFloat(name string) (float64, bool) {
	s, ok := p.resolve(name)
	if !ok {
		return 0, false
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

func String(name, description string) Parameter {
	return Parameter{Name: name, Description: description, Type: "string"}
}

func Int(name, description string) Parameter {
	return Parameter{Name: name, Description: description, Type: "int"}
}

func Bool(name, description string) Parameter {
	return Parameter{Name: name, Description: description, Type: "bool"}
}

func Float(name, description string) Parameter {
	return Parameter{Name: name, Description: description, Type: "float"}
}

func (p Parameter) WithDefault(val string) Parameter {
	p.Default = val
	return p
}

func (p Parameter) WithOptions(opts ...string) Parameter {
	p.Options = opts
	return p
}

func (p Parameter) WithRequired() Parameter {
	p.Required = true
	return p
}

type Capability[T any] interface {
	Name() string
	Description() string
	Input() any
	Parameters() []Parameter
	Match(ctx ExecutionContext, input T) error
	Invoke(ctx ExecutionContext, input T, output Emitter) error
}

type PeriodicCapability interface {
	Full() time.Duration
}

type TimeoutCapability interface {
	Timeout() int
}

type Emitter interface {
	Emit(models ...any) error
}

type EmitterFunc func(models ...any) error

func (f EmitterFunc) Emit(models ...any) error { return f(models...) }
