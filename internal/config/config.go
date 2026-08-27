package config

import (
	"fmt"
	"os"
	"strconv"
	"time"
)

type Config struct {
	Addr                                   string
	ReadTimeout, WriteTimeout, IdleTimeout time.Duration
	MaxBody                                int64
	BatchWorkers                           int
	Environment                            string
	DevelopmentKMS                         bool
}

func Load() Config {
	c := Config{Addr: env("ADDR", ":8080"), ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 30 * time.Second, MaxBody: 1 << 20, BatchWorkers: 4, Environment: env("ENVIRONMENT", "development"), DevelopmentKMS: env("DEVELOPMENT_KMS", "true") == "true"}
	c.ReadTimeout = duration("READ_TIMEOUT", c.ReadTimeout)
	c.WriteTimeout = duration("WRITE_TIMEOUT", c.WriteTimeout)
	c.IdleTimeout = duration("IDLE_TIMEOUT", c.IdleTimeout)
	c.MaxBody = int64(number("MAX_BODY", int(c.MaxBody)))
	c.BatchWorkers = number("BATCH_WORKERS", c.BatchWorkers)
	return c
}
func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}
func duration(k string, d time.Duration) time.Duration {
	if v := os.Getenv(k); v != "" {
		if x, e := time.ParseDuration(v); e == nil {
			return x
		}
	}
	return d
}
func number(k string, d int) int {
	if v := os.Getenv(k); v != "" {
		if x, e := strconv.Atoi(v); e == nil && x > 0 {
			return x
		}
	}
	return d
}
func (c Config) Validate() error {
	if c.Addr == "" || c.MaxBody < 1024 || c.BatchWorkers < 1 {
		return fmt.Errorf("invalid configuration")
	}
	if c.Environment == "production" && c.DevelopmentKMS {
		return fmt.Errorf("development KMS cannot run in production")
	}
	return nil
}
func (c Config) Public() map[string]any {
	return map[string]any{"addr": c.Addr, "environment": c.Environment, "max_body": c.MaxBody, "batch_workers": c.BatchWorkers, "development_kms": c.DevelopmentKMS}
}
