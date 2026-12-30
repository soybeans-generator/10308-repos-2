package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/disney"
   "fmt"
   "log"
   "os"
)

var configs = []config{
   {PlayReady: "!"},
   {Email: "!"},
   {Passcode: "!"},
   {Profile: "!"},
   {Address: "!"},
   {Media: "!"},
   {Hls: 1},
   {Do: "email"},
   {Do: "passcode"},
   {Do: "profile"},
   {Do: "address"},
   {Do: "media"},
   {Do: "hls"},
}

func main() {
   log.SetFlags(log.Ltime)
   err := new(config).do(os.Args[1:])
   if err != nil {
      log.Print(err)
   }
}

type config struct {
   PlayReady string
   Email     string
   Passcode  string
   Profile   string
   Address   string
   Media     string
   Hls       int64
}

func (c *config) do(args []string) error {
   if len(args) == 0 {
      log.Print("disney write")
      log.Print("disney read")
      return nil
   }
   if args[0] == "write" {
      return maya.ConfigWrite("disney.txt", configs)
   }
   err := maya.ConfigRead("disney.txt", c)
   if err != nil {
      return err
   }
   switch c.Do {
   case "email":
      return c.do_email()
   case "passcode":
      return c.do_passcode()
   case "profile":
      return c.do_profile()
   case "address":
      return c.do_address()
   case "media":
      return c.do_media()
   case "hls":
      return c.do_hls()
   }
   return nil
}
