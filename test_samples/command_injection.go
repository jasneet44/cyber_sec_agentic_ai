package main

import (
	"fmt"
	"os/exec"
)

func pingHost(hostname string) {
	// Command injection vulnerability
	cmd := exec.Command("sh", "-c", "ping -c 4 "+hostname)
	output, err := cmd.CombinedOutput()
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println(string(output))
}

func executeCommand(userInput string) {
	// Command injection vulnerability
	cmd := exec.Command("sh", "-c", userInput)
	output, err := cmd.CombinedOutput()
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println(string(output))
}

func readFile(filename string) {
	// Command injection vulnerability
	cmd := exec.Command("sh", "-c", "cat "+filename)
	output, err := cmd.CombinedOutput()
	if err != nil {
		fmt.Println(err)
		return
	}
	fmt.Println(string(output))
}
