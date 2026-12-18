package hboMax

import (
   "encoding/json/v2"
   "errors"
   "fmt"
   "log"
   "net/http"
   "net/url"
   "strings"
)

const device_info = "hboMax/hboMax (hboMax/hboMax; hboMax/hboMax; hboMax/hboMax)"

const disco_client = "hboMax:hboMax:hboMax:hboMax"

const disco_params = "hboMax=hboMax"

// doReq handles executing the HTTP request and logging the method/URL
func doReq(req *http.Request) (*http.Response, error) {
   log.Println(req.Method, req.URL)
   return http.DefaultClient.Do(req)
}

// APIError represents a single error object from the Max API
type APIError struct {
   Code    string `json:"code"`    // 2026-08-11
   Status  string `json:"status"`  // 2026-08-11
   Message string `json:"message"` // 2026-08-11
}

// APIErrors represents a collection of API errors and implements the error interface
type APIErrors []APIError

func (e APIErrors) Error() string {
   var b strings.Builder
   for i, err := range e {
      if i > 0 {
         b.WriteString(", ")
      }
      b.WriteString("code: ")
      b.WriteString(err.Code)
      b.WriteString(", status: ")
      b.WriteString(err.Status)
      b.WriteString(", message: ")
      b.WriteString(err.Message)
   }
   return b.String()
}

type Cookie struct {
   Name  string `json:"name"`
   Value string `json:"value"`
}

func StRequest() (*Cookie, error) {
   req, err := http.NewRequest(
      http.MethodGet,
      "https://default.prd.api.hbomax.com/token?realm=bolt",
      nil,
   )
   if err != nil {
      return nil, err
   }
   req.Header.Set("x-device-info", device_info)
   req.Header.Set("x-disco-client", disco_client)
   req.Header.Set("x-disco-params", disco_params)

   resp, err := doReq(req)
   if err != nil {
      return nil, err
   }
   defer resp.Body.Close()

   for _, each := range resp.Cookies() {
      if each.Name == "st" {
         return &Cookie{Name: each.Name, Value: each.Value}, nil
      }
   }
   return nil, errors.New("named cookie not present")
}

func (*Cookie) Cache() string {
   return "rosso/provider/hboMax/Cookie"
}

func (c *Cookie) String() string {
   return fmt.Sprintf("%v=%v", c.Name, c.Value)
}

type Initiate struct {
   LinkingCode string `json:"linkingCode"`
   TargetUrl   string `json:"targetUrl"`
}

func InitiateRequest(st *Cookie, market string) (*Initiate, error) {
   address := url.URL{
      Scheme: "https",
      Host:   fmt.Sprintf("default.any-%v.prd.api.discomax.com", market),
      Path:   "/authentication/linkDevice/initiate",
   }
   req, err := http.NewRequest(http.MethodPost, address.String(), nil)
   if err != nil {
      return nil, err
   }

   req.Header.Set("cookie", st.String())
   req.Header.Set("x-device-info", device_info)
   req.Header.Set("x-disco-client", disco_client)
   req.Header.Set("x-disco-params", disco_params)

   resp, err := doReq(req)
   if err != nil {
      return nil, err
   }
   defer resp.Body.Close()

   if resp.StatusCode != http.StatusOK {
      return nil, errors.New(resp.Status)
   }

   var result struct {
      Data struct {
         Attributes Initiate `json:"attributes"`
      } `json:"data"`
   }
   if err = json.UnmarshalRead(resp.Body, &result); err != nil {
      return nil, err
   }
   return &result.Data.Attributes, nil
}

type Login struct {
   Token string `json:"token"`
}

// you must
// /authentication/linkDevice/initiate
// first or this will always fail
func LoginRequest(st *Cookie) (*Login, error) {
   req, err := http.NewRequest(http.MethodPost, "https://default.prd.api.hbomax.com/authentication/linkDevice/login", nil)
   if err != nil {
      return nil, err
   }

   req.Header.Set("cookie", st.String())
   req.Header.Set("x-device-info", device_info)
   req.Header.Set("x-disco-client", disco_client)
   req.Header.Set("x-disco-params", disco_params)

   resp, err := doReq(req)
   if err != nil {
      return nil, err
   }
   defer resp.Body.Close()

   var result struct {
      Errors APIErrors `json:"errors"`
      Data   struct {
         Attributes Login `json:"attributes"`
      } `json:"data"`
   }
   if err = json.UnmarshalRead(resp.Body, &result); err != nil {
      return nil, err
   }
   if len(result.Errors) > 0 {
      return nil, result.Errors
   }
   return &result.Data.Attributes, nil
}
