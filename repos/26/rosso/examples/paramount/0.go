package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/paramount"
   "log"
   "os"
)

var configs = []config{
   {App: "!"},
   {PlayReady: "!"},
   {Username: "!"},
   {Password: "!"},
   {ContentId: "!"},
   {Dash: "!"},
   {Cookie: true},
   {Do: "username password"},
   {Do: "content id"},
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
   App       string
   PlayReady string
   Username  string
   Password  string
   ContentId string
   Dash      string
   Cookie    bool
   Do        string
}

func (c *config) do(args []string) error {
   if len(args) == 0 {
      log.Print("paramount write")
      log.Print("paramount read")
      return nil
   }
   if args[0] == "write" {
      return maya.ConfigWrite("paramount.txt", configs)
   }
   err := maya.ConfigRead("paramount.txt", c)
   if err != nil {
      return err
   }
   switch c.Do {
   case "username password":
      return c.do_username_password()

   case "content id":
      return c.do_content_id()
   case "dash":
      return c.do_dash()
   }
   return nil
}

func (c *config) do_username_password() error {
   app, err := paramount.GetApp(c.App)
   if err != nil {
      return err
   }
   cbs_com, err := app.FetchCbsCom(c.Username, c.Password)
   if err != nil {
      return err
   }
   return maya.CacheWrite(cbs_com)
}
