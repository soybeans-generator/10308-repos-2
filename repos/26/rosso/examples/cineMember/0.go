package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/cineMember"
   "log"
   "os"
)

var configs = []config{
   {Email: "!"},
   {Password: "!"},
   {Address: "!"},
   {Dash: "!"},
   {Do: "email password"},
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
   Email    string
   Password string
   Address  string
   Dash     string
   Do       string
}

func (c *config) do(args []string) error {
   if len(args) == 0 {
      log.Print("cineMember write")
      log.Print("cineMember read")
      return nil
   }
   if args[0] == "write" {
      return maya.ConfigWrite("cineMember.txt", c)
   }
   err := maya.ConfigRead("cineMember.txt", c)
   if err != nil {
      return err
   }
   switch c.Do {
   case "email password":
      return c.do_email_password()
   case "address":
      return c.do_address()
   case "dash":
      return c.do_dash_id()
   }
   return nil
}

func (c *config) do_email_password() error {
   phpSessId, err := cineMember.GetPhpSessId()
   if err != nil {
      return err
   }
   err = cineMember.FetchLogin(phpSessId, c.Email, c.Password)
   if err != nil {
      return err
   }
   return maya.CacheWrite(phpSessId)
}
