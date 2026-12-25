package main

import (
   "41.neocities.org/maya"
   "41.neocities.org/rosso/provider/amazon"
   "fmt"
   "log"
   "os"
)

var configs = []config{
   {BitrateAdaptation: CBR},
   {BitrateAdaptation: CVBR},
   {Do: CompleteLogin},
   {Do: InitiateLogin},
   {Do: Playback},
   {DynamicRange: DolbyVision},
   {DynamicRange: HDR10},
   {DynamicRange: None},
   {VideoCodec: H264},
   {VideoCodec: H265},
}

func main() {
   log.SetFlags(log.Ltime)
   err := new(config).do(os.Args[1:])
   if err != nil {
      log.Print(err)
   }
}

type config struct {
   BitrateAdaptation value
   DashId            string
   DeviceTypeId      string
   Do                value
   DynamicRange      value
   PlayReadyFolder   string
   TitleId           string
   VideoCodec        value
}

type value int

const (
   CBR value = iota
   CVBR
   CompleteLogin
   DolbyVision
   H264
   H265
   HDR10
   InitiateLogin
   None
   Playback
)

func (v value) String() string {
   switch v {
   case CBR:
      return "CBR"
   case CVBR:
      return "CVBR"
   case CompleteLogin:
      return "CompleteLogin"
   case DolbyVision:
      return "DolbyVision"
   case H264:
      return "H264"
   case H265:
      return "H265"
   case HDR10:
      return "HDR10"
   case InitiateLogin:
      return "InitiateLogin"
   case None:
      return "None"
   case Playback:
      return "Playback"
   }
   panic("value.String")
}
