package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/molotov"
   "log"
   "os"
)

var configs = []config{
   {Widevine: "!"},
   {Username: "!"},
   {Password: "!"},
   {Code: "!"},
   {Asset: "!"},
   {Dash: "!"},
   {Do: "username password"},
   {Do: "code"},
   {Do: "asset"},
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
   Username string
   Password string
   Code     string
   Asset    string
   Dash     string
   Do       string
}

func (c *config) do(args []string) error {
   if len(args) == 0 {
      log.Print("molotov write")
      log.Print("molotov read")
      return nil
   }
   if args[0] == "write" {
      return maya.ConfigWrite("molotov.txt", configs)
   }
   err := maya.ConfigRead("molotov.txt", c)
   if err != nil {
      return err
   }
   switch c.Do {

   case "username password":
      return c.do_username_password()
   case "code":
      return c.do_code()
   case "asset":
      return c.do_asset()
   case "dash":
      return c.do_dash()
   }
   return nil
}
