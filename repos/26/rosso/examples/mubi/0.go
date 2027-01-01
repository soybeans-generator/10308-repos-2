package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/mubi"
   "fmt"
   "log"
   "os"
   "path"
)

var configs = []config{
   {Widevine: "!"},
   {Do: "link code"},
   {Do: "session"},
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
   Do       string
   Address  string
   Mubi     int64
   Dash     string
}

func (c *config) do(args []string) error {
   if len(args) == 0 {
      log.Print("mubi write")
      log.Print("mubi read")
      return nil
   }
   if args[0] == "write" {
      return maya.ConfigWrite("mubi.txt", configs)
   }
   err := maya.ConfigRead("mubi.txt", c)
   if err != nil {
      return err
   }
   switch c.Do {
   case "link code":
      return do_link_code()
   case "session":
      return do_session()
   case "address":
      return c.do_address()
   case "mubi":
      return c.do_mubi()
   case "dash":
      return c.do_dash()
   }
   return nil
}
