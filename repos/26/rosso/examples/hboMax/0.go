package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/hboMax"
   "fmt"
   "log"
   "os"
)

var configs = []config{
   {Dash: "!"},
   {Do: "initiate"},
   {Do: "login"},
   {Do: "movie"},
   {Do: "edit"},
   {Do: "dash"},
   {Edit: "!"},
   {Initiate: "amer"},
   {Initiate: "apac"},
   {Initiate: "emea"},
   {Initiate: "latam"},
   {Movie: "!"},
   {PlayReady: "!"},
}

func main() {
   log.SetFlags(log.Ltime)
   err := new(config).do(os.Args[1:])
   if err != nil {
      log.Print(err)
   }
}

type config struct {
   Dash      string
   Do        string
   Edit      string
   Initiate  string
   Movie     string
   PlayReady string
}

func (c *config) do(args []string) error {
   if len(args) == 0 {
      log.Print("hboMax write")
      log.Print("hboMax read")
      return nil
   }
   if args[0] == "write" {
      return maya.ConfigWrite("hboMax.txt", configs)
   }
   err := maya.ConfigRead("hboMax.txt", c)
   if err != nil {
      return err
   }
   switch c.Do {
   case "initiate":
      return c.do_initiate()

   case "login":
      return do_login()
   case "movie":
      return c.do_movie()
   case "edit":
      return c.do_edit()
   case "dash":
      return c.do_dash()
   }
   return nil
}

func (c *config) do_initiate() error {
   st, err := hboMax.StRequest()
   if err != nil {
      return err
   }
   initiate, err := hboMax.InitiateRequest(st, c.Initiate)
   if err != nil {
      return err
   }
   fmt.Println(initiate)
   return maya.CacheWrite(st)
}
