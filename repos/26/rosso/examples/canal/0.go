package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/canal"
   "fmt"
   "log"
   "net/http"
   "os"
   "path"
)

var configs = []config{
   {Dash: "!"},
   {Do: "email password"},
   {Do: "tracking"},
   {Do: "tracking season"},
   {Do: "dash"},
   {Email: "!"},
   {Password: "!"},
   {Season: 1},
   {Tracking: "!"},
   {Widevine: "!"},
}

func main() {
   log.SetFlags(log.Ltime)
   err := new(config).do(os.Args[1:])
   if err != nil {
      log.Print(err)
   }
}

type config struct {
   Dash     string
   Do       string
   Email    string
   Password string
   Season   int64
   Tracking string
   Widevine string
}

func (c *config) do(args []string) error {
   if len(args) == 0 {
      log.Print("canal write")
      log.Print("canal read")
      return nil
   }
   if args[0] == "write" {
      return maya.ConfigWrite("canal.txt", configs)
   }
   err := maya.ConfigRead("canal.txt", c)
   if err != nil {
      return err
   }
   switch c.Do {
   case "email password":
      return c.do_email_password()
   case "tracking":
      return c.do_tracking()
   case "tracking season":
      return c.do_tracking_season()
   case "dash":
      return c.do_dash()
   }
   return nil
}
