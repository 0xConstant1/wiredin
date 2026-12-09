package main

import (
	"os/exec"
	"strconv"
)

func setGroup(*exec.Cmd) {}

func stopGroup(cmd *exec.Cmd, force bool) {
	args := []string{"/T", "/PID", strconv.Itoa(cmd.Process.Pid)}
	if force {
		args = append(args, "/F")
	}
	exec.Command("taskkill", args...).Run()
}
