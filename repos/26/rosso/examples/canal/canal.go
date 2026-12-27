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
   {Do: "dash"},
   {Email: "!"},
   {Password: "!"},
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
   case "dash":
      return c.do_dash()
   }
   return nil
}

func (c *config) do_dash() error {
   var manifest maya.Manifest
   err := maya.CacheRead(&manifest)
   if err != nil {
      return err
   }
   var player canal.Player
   err = maya.CacheRead(&player)
   if err != nil {
      return err
   }
   return manifest.DashDownload(c.Dash, &maya.Options{
      Drm:     maya.DrmWidevine,
      License: player.FetchWidevine,
      Device:  c.Widevine,
   })
}

func (c *config) do_email_password() error {
   ticket, err := canal.FetchTicket()
   if err != nil {
      return err
   }
   login, err := ticket.Login(c.Email, c.Password)
   if err != nil {
      return err
   }
   session, err := canal.FetchSession(login.SsoToken)
   if err != nil {
      return err
   }
   return maya.CacheWrite(session)
}

func (c *config) do_tracking() error {
   var session canal.Session
   err := maya.CacheRead(&session)
   if err != nil {
      return err
   }
   player, err := session.Player(c.Tracking)
   if err != nil {
      return err
   }
   manifest := maya.Manifest{Url: player.Url}
   err = manifest.DashList()
   if err != nil {
      return err
   }
   err = maya.CacheWrite(&manifest)
   if err != nil {
      return err
   }
   return maya.CacheWrite(player)
}
