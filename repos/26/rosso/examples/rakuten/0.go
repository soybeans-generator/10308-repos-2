package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/rakuten"
   "fmt"
   "log"
   "os"
)

var configs = []config{
   {PlayReady: "!"},
   {Address: "!"},
   {AudioLanguage: "!"},
   {Dash: "!"},
   {Do: "address"},
   {Do: "audio language"},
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
   PlayReady     string
   Address       string
   AudioLanguage string
   Dash          string
   Do            string
}

func (c *config) do(args []string) error {
   if len(args) == 0 {
      log.Print("rakuten write")
      log.Print("rakuten read")
      return nil
   }
   if args[0] == "write" {
      return maya.ConfigWrite("rakuten.txt", configs)
   }
   err := maya.ConfigRead("rakuten.txt", c)
   if err != nil {
      return err
   }
   switch c.Do {
   case "address":
      return c.do_address()
   case "audio language":
      return c.do_audio_language()
   case "dash":
      return c.do_dash()
   }
   return nil
}
