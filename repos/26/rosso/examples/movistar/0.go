package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/movistar"
   "log"
   "os"
)

var configs = []config{
   {Widevine: "!"},
   {Email: "!"},
   {Password: "!"},
   {Content: 1},
   {Dash: "!"},
   {Do: "email password"},
   {Do: "content"},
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
   Email    string
   Password string
   Content  int64
   Dash     string
   Do       string
}

func (c *config) do(args []string) error {
   if len(args) == 0 {
      log.Print("movistar write")
      log.Print("movistar read")
      return nil
   }
   if args[0] == "write" {
      return maya.ConfigWrite("movistar.txt", configs)
   }
   err := maya.ConfigRead("movistar.txt", c)
   if err != nil {
      return err
   }
   switch c.Do {
   case "email password":
      return c.do_email_password()
   case "content":
      return c.do_content()
   case "dash":
      return c.do_dash()
   }
   return nil
}
