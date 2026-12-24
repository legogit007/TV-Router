//go:build boringssl

package accel

import (
	"github.com/legogit007/tv-router/golib/internal/boringssl"
	"golang.org/x/crypto/chacha20poly1305"
)

func init() { chacha20poly1305.SetFast(boringssl.Seal, boringssl.Open) }
