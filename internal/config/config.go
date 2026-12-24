// internal/config/config.go
package config

import (
	"github.com/osmitickets-stack/osmi-gateway/internal/transportsecurity"
	"log"
	"os"
	"strconv"
	"strings"
)

type Config struct {
	GRPCTLS                transportsecurity.Config
	HTTPPort               string
	GRPCServerAddr         string
	Environment            string
	LogLevel               string
	ReadTimeout            int
	WriteTimeout           int
	JWTSecret              string
	RedisURL               string
	RedisPassword          string
	RedisDB                int
	CORSOrigins            []string
	TicketTransfersEnabled bool
	TrustedProxyCIDRs      string
}

func Load() *Config {
	return &Config{
		GRPCTLS: transportsecurity.Config{
			CAFile:     getEnv("GRPC_TLS_CA_FILE", ""),
			CertFile:   getEnv("GRPC_TLS_CERT_FILE", ""),
			KeyFile:    getEnv("GRPC_TLS_KEY_FILE", ""),
			ServerName: getEnv("GRPC_TLS_SERVER_NAME", "osmi-server"),
		},
		HTTPPort:               getEnv("HTTP_PORT", "8083"),
		GRPCServerAddr:         getEnv("GRPC_SERVER_ADDR", "localhost:50051"),
		Environment:            getEnv("ENVIRONMENT", "development"),
		LogLevel:               getEnv("LOG_LEVEL", "info"),
		ReadTimeout:            getEnvAsInt("READ_TIMEOUT", 15),
		WriteTimeout:           getEnvAsInt("WRITE_TIMEOUT", 15),
		JWTSecret:              getEnv("JWT_SECRET_KEY", ""),
		RedisURL:               getEnv("REDIS_URL", "localhost:6379"),
		RedisPassword:          getEnv("REDIS_PASSWORD", ""),
		RedisDB:                getEnvAsInt("REDIS_DB", 0),
		CORSOrigins:            getEnvAsSlice("CORS_ORIGINS", []string{"http://localhost:3000", "https://www.myosmi.com", "https://myosmi.com"}),
		TicketTransfersEnabled: getEnv("ENABLE_TICKET_TRANSFERS", "false") == "true",
		TrustedProxyCIDRs:      getEnv("TRUSTED_PROXY_CIDRS", ""),
	}
}

func getEnv(key, defaultValue string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return defaultValue
}

func getEnvAsInt(key string, defaultValue int) int {
	if value := os.Getenv(key); value != "" {
		if intVal, err := strconv.Atoi(value); err == nil {
			return intVal
		}
		log.Printf("Warning: invalid integer for %s, using default", key)
	}
	return defaultValue
}

func getEnvAsSlice(key string, defaultValue []string) []string {
	if value := os.Getenv(key); value != "" {
		parts := strings.Split(value, ",")
		for i, part := range parts {
			parts[i] = strings.TrimSpace(part)
		}
		return parts
	}
	return defaultValue
}
