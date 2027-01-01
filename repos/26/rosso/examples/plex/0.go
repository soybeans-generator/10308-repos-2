package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/plex"
   "log"
   "os"
)

var configs = []config{
   {Widevine: "!"},
   {Address: "!"},
   {Dash: "!"},
   {Do: "address"},
   {Do: "dash"},
}

func main() {
   log.SetFlags(log.Ltime)
   err := new(config).do(os.Args[1:])
   if err != nil {
      log.Print(err)
   }
}

type config struct {
   Widevine string
   Address  string
   Dash     string
   Do       string
}

func (c *config) do(args []string) error {
   if len(args) == 0 {
      log.Print("plex write")
      log.Print("plex read")
      return nil
   }
   if args[0] == "write" {
      return maya.ConfigWrite("plex.txt", configs)
   }
   err := maya.ConfigRead("plex.txt", c)
   if err != nil {
      return err
   }
   switch c.Do {
   case "address":
      return c.do_address()
   case "dash":
      return c.do_dash()
   }
   return nil
}
