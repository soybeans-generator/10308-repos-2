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
   {Address: "!"},
   {Dash: "!"},
   {Do: "address"},
   {Do: "dash"},
   {Do: "link code"},
   {Do: "mubi"},
   {Do: "session"},
   {Mubi: 1},
   {Widevine: "!"},
}

func do_link_code() error {
   link_code, err := mubi.FetchLinkCode()
   if err != nil {
      return err
   }
   fmt.Println(link_code)
   return maya.CacheWrite(link_code)
}

func do_session() error {
   var link_code mubi.LinkCode
   err := maya.CacheRead(&link_code)
   if err != nil {
      return err
   }
   session, err := link_code.FetchSession()
   if err != nil {
      return err
   }
   return maya.CacheWrite(session)
}

func main() {
   log.SetFlags(log.Ltime)
   err := new(config).do(os.Args[1:])
   if err != nil {
      log.Print(err)
   }
}

type config struct {
   Address  string
   Dash     string
   Do       string
   Mubi     int64
   Widevine string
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

func (c *config) do_address() error {
   film, err := mubi.FetchFilm(path.Base(c.Address))
   if err != nil {
      return err
   }
   fmt.Println(film)
   return nil
}

func (c *config) do_dash_id() error {
   var manifest maya.Manifest
   err := maya.CacheRead(&manifest)
   if err != nil {
      return err
   }
   var session mubi.Session
   err = maya.CacheRead(&session)
   if err != nil {
      return err
   }
   return manifest.DashDownload(c.Dash, &maya.Options{
      Drm:     maya.DrmWidevine,
      License: session.FetchWidevine,
      Device:  c.Widevine,
   })
}

func (c *config) do_mubi() error {
   var session mubi.Session
   err := maya.CacheRead(&session)
   if err != nil {
      return err
   }
   err = session.FetchViewing(c.Mubi)
   if err != nil {
      return err
   }
   secure_url, err := session.FetchSecureUrl(c.Mubi)
   if err != nil {
      return err
   }
   manifest := maya.Manifest{Url: secure_url.GetManifest()}
   err = manifest.DashList()
   if err != nil {
      return err
   }
   return maya.CacheWrite(&manifest)
}
