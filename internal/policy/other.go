//go:build !linux

package policy

import "errors"

var errPlatform = errors.New("network policy requires Linux or Android")

func Prepare(Config) error   { return errPlatform }
func Unprepare(Config) error { return errPlatform }
func Activate(Config) error  { return errPlatform }
func Deactivate() error      { return errPlatform }
func Cleanup() error         { return errPlatform }
func Healthy(Config) error   { return errPlatform }
func Repair(Config) error            { return errPlatform }
func DetectIPv6(string) string       { return "" }
func StartNode(Config) error         { return errPlatform }
func StopNode(Config) error  { return errPlatform }
