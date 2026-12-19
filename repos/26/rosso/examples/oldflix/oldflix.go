package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/oldflix"
   "log"
   "os"
)

func main() {
   log.SetFlags(log.Ltime)
   if err := new(settings).do(); err != nil {
      log.Fatal(err)
   }
}

type settings struct {
   browse   maya.FlagString
   hls_id   maya.FlagInt
   password maya.FlagString
   username maya.FlagString
}

func (s *settings) do() error {
   flags := maya.FlagSet{
      {Name: "username", Value: &s.username, Needs: []string{"password"}},
      {Name: "password", Value: &s.password, Needs: []string{"username"}},
      {Name: "browse-id", Value: &s.browse},
      {Name: "hls-id", Value: &s.hls_id},
   }
   if err := flags.Parse(os.Args[1:]); err != nil {
      return err
   }
   if s.username != "" {
      if s.password != "" {
         return s.do_username_password()
      }
   }
   if s.browse != "" {
      return s.do_browse()
   }
   if s.hls_id >= 1 {
      return s.do_hls_id()
   }
   return flags.Usage(os.Stderr, "oldflix")
}

func (s *settings) do_browse() error {
   var login oldflix.Login
   err := maya.CacheDecode(&login)
   if err != nil {
      return err
   }
   browse, err := login.FetchBrowse(string(s.browse))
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
   if err = manifest.HlsList(); err != nil {
      return err
   }
   return maya.CacheEncode(&manifest)
}

func (s *settings) do_hls_id() error {
   var manifest maya.Manifest
   err := maya.CacheDecode(&manifest)
   if err != nil {
      return err
   }
   return manifest.HlsDownload(int(s.hls_id), nil)
}

func (s *settings) do_username_password() error {
   login, err := oldflix.FetchLogin(string(s.username), string(s.password))
   if err != nil {
      return err
   }
   return maya.CacheEncode(login)
}
