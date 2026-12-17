package cmddemo

import "os/exec"

func runShellUnsafe(userDir string) ([]byte, error) {
	// ruleid: sast.go.command-injection
	return exec.Command("sh", "-c", "ls "+userDir).CombinedOutput()
}

func runDynamicBinUnsafe(userBin string) ([]byte, error) {
	// ruleid: sast.go.command-injection
	return exec.Command(userBin, "--version").CombinedOutput()
}

func runSafeFixedBin(userDir string) ([]byte, error) {
	// ok: sast.go.command-injection
	return exec.Command("ls", "-la", userDir).CombinedOutput()
}

func runSafeStaticShell() ([]byte, error) {
	// ok: sast.go.command-injection
	return exec.Command("sh", "-c", "uptime").CombinedOutput()
}
