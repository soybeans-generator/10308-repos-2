package main

import (
   "fmt"
   "log"
   "os/exec"
   "strings"
   "time"
)

const (
   fail = "\x1b[30;101m Fail \x1b[m"
   pass = "\x1b[30;102m Pass \x1b[m"
)

func main() {
   if err := printBoard(); err != nil {
      log.Fatal(err)
   }
}

func printBoard() error {
   board, err := GenerateGitBoard()
   if err != nil {
      return err
   }

   fmt.Printf("%s additions\ttarget:%d\tactual:%d\n", board.AddStatus, board.Target, board.Add)
   fmt.Printf("%s deletions\ttarget:%d\tactual:%d\n", board.DeleteStatus, board.Target, board.Delete)
   fmt.Printf("%s changed files\ttarget:%d\tactual:%d\n", board.ChangeStatus, board.Target, board.Change)
   fmt.Printf("%s last commit\ttarget:%s\tactual:%s\n", board.DateStatus, board.Then, board.Now)

   return nil
}

func run(name string, args ...string) (string, error) {
   var data strings.Builder
   command := exec.Command(name, args...)
   command.Stdout = &data
   fmt.Println(command.Args)
   err := command.Run()
   if err != nil {
      return "", err
   }
   return data.String(), nil
}

type GitBoard struct {
   Add          int
   AddStatus    string
   Delete       int
   DeleteStatus string
   Change       int
   ChangeStatus string
   Target       int
   Then         string
   Now          string
   DateStatus   string
}

func GenerateGitBoard() (*GitBoard, error) {
   g := &GitBoard{}

   _, err := run("git", "add", ".")
   if err != nil {
      return nil, err
   }
   data, err := run("git", "diff", "--cached", "--numstat")
   if err != nil {
      return nil, err
   }
   lines := strings.FieldsFunc(data, func(r rune) bool {
      return r == '\n'
   })
   for _, line := range lines {
      var add, del int
      fmt.Sscan(line, &add, &del)
      g.Add += add
      g.Delete += del
      g.Change++
   }

   g.Target = 100
   if g.Add >= g.Target {
      g.AddStatus = pass
   } else {
      g.AddStatus = fail
   }
   if g.Delete >= g.Target {
      g.DeleteStatus = pass
   } else {
      g.DeleteStatus = fail
   }
   if g.Change >= g.Target {
      g.ChangeStatus = pass
   } else {
      g.ChangeStatus = fail
   }

   g.Then, err = run("git", "log", "-1", "--format=%cI")
   if err != nil {
      return nil, err
   }
   if len(g.Then) >= 11 {
      g.Then = g.Then[:10]
   }

   g.Now = time.Now().AddDate(0, 0, -1).String()[:10]
   if g.Then <= g.Now {
      g.DateStatus = pass
   } else {
      g.DateStatus = fail
   }

   return g, nil
}
