package main

import (
   "fmt"
   "log"
   "os"
   "os/exec"
)

const (
   invert = "\x1b[7m"
   reset  = "\x1b[m"
)

func main() {
   if err := printGitStatus(); err != nil {
      log.Fatal(err)
   }
}

// printGitStatus prints the git status of every git repository in the
// current directory, highlighting each directory name.
func printGitStatus() error {
   dirs, err := os.ReadDir(".")
   if err != nil {
      return err
   }
   for _, dir := range dirs {
      _, err := os.Stat(dir.Name() + "/.git")
      if err != nil {
         continue
      }
      cmd := exec.Command("git", "status")
      cmd.Dir = dir.Name()
      cmd.Stderr = os.Stderr
      cmd.Stdout = os.Stdout
      fmt.Printf("%v Dir %v %v\n", invert, reset, cmd.Dir)
      if err := cmd.Run(); err != nil {
         return err
      }
   }
   return nil
}
