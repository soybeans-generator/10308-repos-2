package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/roku"
   "fmt"
   "log"
   "os"
)

var configs = []config{
   {Widevine: "!"},
   {Do: "account activation"},
   {Do: "activation status"},
   {Do: "roku"},
   {Do: "dash"},
   {UseAccount: "!"},
}

func main() {
   log.SetFlags(log.Ltime)
   err := new(config).do(os.Args[1:])
   if err != nil {
      log.Print(err)
   }
}

type config struct {
   Widevine   string
   Do         string
   Roku       string
   Dash       string
   UseAccount string
}

func (c *config) do(args []string) error {
   if len(args) == 0 {
      log.Print("roku write")
      log.Print("roku read")
      return nil
   }
   if args[0] == "write" {
      return maya.ConfigWrite("roku.txt", configs)
   }
   err := maya.ConfigRead("roku.txt", c)
   if err != nil {
      return err
   }
   switch c.Do {

   case "account activation":
      return c.do_account_activation()
   case "activation status":
      return c.do_activation_status()
   case "roku":
      return c.do_roku()
   case "dash":
      return c.do_dash()
   }
   return nil
}
