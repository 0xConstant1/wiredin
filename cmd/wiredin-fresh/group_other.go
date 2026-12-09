//go:build !unix && !windows

package main

import "os/exec"

func setGroup(*exec.Cmd) {}

func stopGroup(cmd *exec.Cmd, _ bool) { cmd.Process.Kill() }
