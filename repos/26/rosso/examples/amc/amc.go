package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/amc"
   "errors"
   "log"
   "os"
)

var configs = []config{
   {Widevine: "L3 MIRC Electronics Ltd. ONIDA - Android TV"},
   {Email: "!"},
   {Password: "!"},
   {Movie: 1055376},
   {Dash: "10"},
   {Do: "email password"},
   {Do: "movie"},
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
   Movie    int64
   Dash     string
   Do       string
}

func (c *config) do(args []string) error {
   if len(args) == 0 {
      log.Print("amc write")
      log.Print("amc read")
      return nil
   }
   if args[0] == "write" {
      return maya.ConfigWrite("amc.txt", configs)
   }
   err := maya.ConfigRead("amc.txt", c)
   if err != nil {
      return err
   }
   switch c.Do {
   case "email password":
      return c.do_email_password()
   case "movie":
      return c.do_movie()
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
   var stream amc.Stream
   err = maya.CacheRead(&stream)
   if err != nil {
      return err
   }
   if stream.DRM == nil {
      return errors.New("stream has no DRM block")
   }
   return manifest.DashDownload(c.Dash, &maya.Options{
      Drm:    maya.DrmWidevine,
      Device: c.Widevine,
      License: func(body []byte) ([]byte, error) {
         return amc.License(stream.DRM.URL, stream.DRM.Authorization(), body)
      },
   })
}

func (c *config) do_email_password() error {
   auth_data, err := amc.Login(c.Email, c.Password)
   if err != nil {
      return err
   }
   return maya.CacheWrite(auth_data)
}

func (c *config) do_movie() error {
   var auth_data amc.AuthData
   err := maya.CacheRead(&auth_data)
   if err != nil {
      return err
   }
   if auth_data.Expired() {
      return errors.New("session expired, run again with --email and --password")
   }
   vod, err := amc.GetVod(&auth_data, c.Movie)
   if err != nil {
      return err
   }
   stream, err := amc.GetStream(&auth_data, vod.PlayerURLCallback)
   if err != nil {
      return err
   }
   manifest := maya.Manifest{Url: stream.URL}
   err = manifest.DashList()
   if err != nil {
      return err
   }
   err = maya.CacheWrite(&manifest)
   if err != nil {
      return err
   }
   return maya.CacheWrite(stream)
}
