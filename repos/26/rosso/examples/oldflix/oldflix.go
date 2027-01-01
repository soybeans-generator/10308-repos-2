package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/oldflix"
   "log"
   "os"
)

var configs = []config{
   {Username: "!"},
   {Password: "!"},
   {Browse: "!"},
   {Hls: 1},
   {Do: "username password"},
   {Do: "browse"},
   {Do: "hls"},
}

func main() {
   log.SetFlags(log.Ltime)
   err := new(config).do(os.Args[1:])
   if err != nil {
      log.Print(err)
   }
}

type config struct {
   Username string
   Password string
   Browse   string
   Hls      int64
   Do       string
}

func (c *config) do(args []string) error {
   if len(args) == 0 {
      log.Print("oldflix write")
      log.Print("oldflix read")
      return nil
   }
   if args[0] == "write" {
      return maya.ConfigWrite("oldflix.txt", configs)
   }
   err := maya.ConfigRead("oldflix.txt", c)
   if err != nil {
      return err
   }
   switch c.Do {
   case "username password":
      return c.do_username_password()
   case "browse":
      return c.do_browse()
   case "hls":
      return c.do_hls()
   }
   return nil
}

func (c *config) do_browse() error {
   var login oldflix.Login
   err := maya.CacheRead(&login)
   if err != nil {
      return err
   }
   browse, err := login.FetchBrowse(c.Browse)
   if err != nil {
      return err
   }
   original, err := browse.GetOriginal()
   if err != nil {
      return err
   }
   watch, err := browse.FetchWatch(original.Id, login.Token)
   if err != nil {
      return err
   }
   manifest := maya.Manifest{Url: watch.Playlist[0].File}
   err = manifest.HlsList()
   if err != nil {
      return err
   }
   return maya.CacheWrite(&manifest)
}

func (c *config) do_hls() error {
   var manifest maya.Manifest
   err := maya.CacheRead(&manifest)
   if err != nil {
      return err
   }
   return manifest.HlsDownload(c.Hls, nil)
}

func (c *config) do_username_password() error {
   login, err := oldflix.FetchLogin(c.Username, c.Password)
   if err != nil {
      return err
   }
   return maya.CacheWrite(login)
}
