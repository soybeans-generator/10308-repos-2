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

func (c *config) do_content_id() error {
   app, err := paramount.GetApp(c.App)
   if err != nil {
      return err
   }
   var cbs_com *paramount.Cookie
   if c.Cookie {
      cbs_com = &paramount.Cookie{}
      err = maya.CacheRead(cbs_com)
      if err != nil {
         return err
      }
   }
   session, err := app.FetchStreamingUrl(c.ContentId, cbs_com)
   if err != nil {
      return err
   }
   manifest := maya.Manifest{Url: session.StreamingUrl}
   err = manifest.DashList()
   if err != nil {
      return err
   }
   return maya.CacheWrite(&manifest)
}

func (c *config) do_dash() error {
   // 1. manifest
   var manifest maya.Manifest
   err := maya.CacheRead(&manifest)
   if err != nil {
      return err
   }
   // 2. app
   app, err := paramount.GetApp(c.App)
   if err != nil {
      return err
   }
   // 3. cookie
   var cbs_com *paramount.Cookie
   if c.Cookie {
      cbs_com = &paramount.Cookie{}
      err = maya.CacheRead(cbs_com)
      if err != nil {
         return err
      }
   }
   // 4. session
   session, err := app.FetchPlayReady(c.ContentId, cbs_com)
   if err != nil {
      return err
   }
   return manifest.DashDownload(c.Dash, &maya.Options{
      Drm:     maya.DrmPlayReady,
      License: session.Fetch,
      Device:  c.PlayReady,
   })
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
