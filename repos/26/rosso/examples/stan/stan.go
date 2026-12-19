package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/stan"
   "fmt"
   "log"
   "os"
)

func main() {
   log.SetFlags(log.Ltime)
   err := new(settings).do()
   if err != nil {
      log.Fatal(err)
   }
}

type settings struct {
   settings   maya.FlagBool
   PlayReady  maya.FlagString
   activation maya.FlagBool
   dash_id    maya.FlagString
   hdr        maya.FlagBool
   program_id maya.FlagInt
   token      maya.FlagBool
   uhd        maya.FlagBool
}

func (*settings) Cache() string {
   return "rosso/examples/stan/settings"
}

func (s *settings) do() error {
   flags := maya.FlagSet{
      {Name: "settings", Value: &s.settings},
      {Name: "playReady-folder", Value: &s.PlayReady},
      {Name: "activation", Value: &s.activation},
      {Name: "token", Value: &s.token},
      {Name: "program-id", Value: &s.program_id},
      {Name: "uhd", Value: &s.uhd, Needs: []string{"program-id"}},
      {Name: "hdr", Value: &s.hdr, Needs: []string{"program-id"}},
      {Name: "dash-id", Value: &s.dash_id},
   }
   if err := flags.Parse(os.Args[1:]); err != nil {
      return err
   }
   switch {
   case bool(s.settings):
      return maya.CachePrint(s)
   case flags.IsSet(&s.PlayReady):
      return maya.CacheEncode(s)
   case bool(s.activation):
      return s.do_activation()
   case bool(s.token):
      return s.do_token()
   case s.program_id >= 1:
      return s.do_program_id()
   case s.dash_id != "":
      return s.do_dash_id()
   }
   return flags.Usage(os.Stderr, "stan")
}

func (s *settings) do_activation() error {
   code, err := stan.FetchActivationCode()
   if err != nil {
      return err
   }
   fmt.Println(code)
   return maya.CacheEncode(code)
}

func (s *settings) do_dash_id() error {
   var (
      manifest maya.Manifest
      media    stan.Media
   )
   err := maya.CacheDecode(&manifest, &media)
   if err != nil {
      return err
   }
   return manifest.DashDownload(string(s.dash_id), &maya.Options{
      Device:  string(s.PlayReady),
      Drm:     maya.DrmPlayReady,
      License: media.LicensePlayReady,
   })
}

func (s *settings) do_program_id() error {
   var token stan.WebToken
   err := maya.CacheDecode(&token)
   if err != nil {
      return err
   }

   var quality stan.Quality
   switch {
   case bool(s.uhd):
      quality = stan.QualityUhd
   case bool(s.hdr):
      quality = stan.QualityUhdHdr
   }

   session, err := token.FetchSession(quality)
   if err != nil {
      return err
   }
   media, err := session.FetchMedia(int(s.program_id), quality.String(), "playready")
   if err != nil {
      return err
   }
   var manifest maya.Manifest
   manifest.Url, err = media.BaseUrl(stan.BaseUrl[0])
   if err != nil {
      return err
   }
   if err = manifest.DashList(); err != nil {
      return err
   }
   return maya.CacheEncode(&manifest, media)
}

func (s *settings) do_token() error {
   var code stan.ActivationCode
   err := maya.CacheDecode(&code)
   if err != nil {
      return err
   }
   token, err := code.FetchToken()
   if err != nil {
      return err
   }
   return maya.CacheEncode(token)
}
