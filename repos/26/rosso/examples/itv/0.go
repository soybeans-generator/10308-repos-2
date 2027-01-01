package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/itv"
   "fmt"
   "log"
   "os"
)

var configs = []config{
   {Widevine: "!"},
   {Address: "!"},
   {Playlist: "!"},
   {Dash: "!"},
   {Do: "address"},
   {Do: "playlist"},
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
   Playlist string
   Dash     string
   Do       string
}

func (c *config) do(args []string) error {
   if len(args) == 0 {
      log.Print("itv write")
      log.Print("itv read")
      return nil
   }
   if args[0] == "write" {
      return maya.ConfigWrite("itv.txt", configs)
   }
   err := maya.ConfigRead("itv.txt", c)
   if err != nil {
      return err
   }
   switch c.Do {
   case "address":
      return c.do_address()
   case "playlist":
      return c.do_playlist()
   case "dash":
      return c.do_dash()
   }
   return nil
}
