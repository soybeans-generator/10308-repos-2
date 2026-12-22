package main

import (
   "bufio"
   "bytes"
   _ "embed"
   "encoding/json/jsontext"
   "flag"
   "fmt"
   "go/format"
   "io"
   "log"
   "net/url"
   "os"
   "strconv"
   "strings"
   "text/template"
)

//go:embed request.tmpl
var goCodeTemplate string

// containsControl reports whether s contains any byte that is unsafe to
// embed verbatim in a Go raw string literal. Newlines and tabs are allowed
// (they render fine inside backticks); everything else below 0x20, plus
// 0x7f (DEL), is treated as unsafe.
func containsControl(s string) bool {
   for i := 0; i < len(s); i++ {
      b := s[i]
      if b < 0x20 && b != '\n' && b != '\t' {
         return true
      }
      if b == 0x7f {
         return true
      }
   }
   return false
}

// goStringLiteral returns a Go string literal for s.
// It prefers a raw string literal (backticks) for readability when s
// contains no backticks and no problematic control characters; otherwise
// it falls back to strconv.Quote, which escapes everything safely.
func goStringLiteral(s string) string {
   if !strings.ContainsRune(s, '`') && !containsControl(s) {
      return "`" + s + "`"
   }
   return strconv.Quote(s)
}

func main() {
   inputFile := flag.String("in", "", "Input HTTP request text file (required)")
   indentJSON := flag.Bool("indent", false, "Pretty-print/indent the JSON body")
   forceForm := flag.Bool("form", false, "Force treating the body as a form-encoded query string (key=value&...)")
   flag.Parse()

   if *inputFile == "" {
      flag.Usage()
      return
   }

   outputFile, err := run(*inputFile, *indentJSON, *forceForm)
   if err != nil {
      log.Fatal(err)
   }

   log.Printf("Success: Generated Go code written to %s\n", outputFile)
}

// run parses the raw request file and generates the corresponding Go
// source file next to it. It returns the path of the generated file.
func run(inputFile string, indentJSON, forceForm bool) (string, error) {
   reqData, err := parseRawRequest(inputFile, indentJSON, forceForm)
   if err != nil {
      return "", fmt.Errorf("parsing request: %w", err)
   }

   tmpl, err := template.New("request.tmpl").Parse(goCodeTemplate)
   if err != nil {
      return "", fmt.Errorf("parsing template: %w", err)
   }

   var buf bytes.Buffer
   if err = tmpl.Execute(&buf, reqData); err != nil {
      return "", fmt.Errorf("executing template: %w", err)
   }

   formattedCode, err := format.Source(buf.Bytes())
   if err != nil {
      formattedCode = buf.Bytes()
   }

   outputFile := inputFile + ".go"
   if err = os.WriteFile(outputFile, formattedCode, 0644); err != nil {
      return "", fmt.Errorf("generating file: %w", err)
   }

   return outputFile, nil
}

type Cookie struct {
   Name  string
   Value string
}

type QueryParam struct {
   Key   string
   Value string
}

type RequestData struct {
   Method      string
   URLScheme   string
   URLHost     string
   URLPath     string
   URLQuery    []QueryParam
   Headers     map[string]string
   Cookies     []Cookie
   Body        string
   HasBody     bool
   HasFormBody bool
   FormParams  []QueryParam
}

func parseRawRequest(filename string, indentBody, forceForm bool) (*RequestData, error) {
   file, err := os.Open(filename)
   if err != nil {
      return nil, err
   }
   defer file.Close()

   reader := bufio.NewReader(file)
   reqData := &RequestData{
      Headers: make(map[string]string),
   }

   firstLine, err := reader.ReadString('\n')
   if err != nil {
      return nil, err
   }

   // Fields splits on any whitespace, so the trailing "\r\n" is irrelevant;
   // it also tolerates repeated spaces between the tokens.
   parts := strings.Fields(firstLine)
   if len(parts) < 3 {
      return nil, fmt.Errorf("invalid request line: %q", firstLine)
   }

   reqData.Method = parts[0]
   path := parts[1]

   host := ""
   for {
      line, err := reader.ReadString('\n')
      if err != nil && err != io.EOF {
         return nil, err
      }

      // Only the line ending is insignificant: a blank line terminates
      // the header block, and for CRLF input that line is just "\r\n".
      line = strings.TrimRight(line, "\r\n")
      if line == "" {
         break
      }

      if key, value, ok := strings.Cut(line, ":"); ok {
         // Drop the optional whitespace after the colon, plus the '\r'
         // that TrimRight above already removed.
         value = strings.TrimLeft(value, " \t")

         if strings.EqualFold(key, "cookie") {
            for c := range strings.SplitSeq(value, ";") {
               c = strings.TrimSpace(c)
               if c == "" {
                  continue
               }
               name, val, _ := strings.Cut(c, "=")
               if strings.HasPrefix(val, `"`) && strings.HasSuffix(val, `"`) && len(val) >= 2 {
                  val = val[1 : len(val)-1]
               }
               reqData.Cookies = append(reqData.Cookies, Cookie{
                  Name:  strconv.Quote(name),
                  Value: strconv.Quote(val),
               })
            }
         } else {
            reqData.Headers[key] = strconv.Quote(value)
         }

         if strings.EqualFold(key, "host") {
            host = value
         }
      }

      if err == io.EOF {
         break
      }
   }

   var rawURL string
   if strings.HasPrefix(path, "http://") || strings.HasPrefix(path, "https://") {
      rawURL = path
   } else {
      rawURL = "https://" + host + path
   }

   parsedURL, err := url.Parse(rawURL)
   if err != nil {
      return nil, err
   }

   reqData.URLScheme = strconv.Quote(parsedURL.Scheme)
   reqData.URLHost = strconv.Quote(parsedURL.Host)
   reqData.URLPath = strconv.Quote(parsedURL.Path)

   for k, vals := range parsedURL.Query() {
      for _, v := range vals {
         reqData.URLQuery = append(reqData.URLQuery, QueryParam{
            Key:   strconv.Quote(k),
            Value: strconv.Quote(v),
         })
      }
   }

   var bodyBytes bytes.Buffer
   if _, err = io.Copy(&bodyBytes, reader); err != nil && err != io.EOF {
      return nil, err
   }

   if bodyBytes.Len() > 0 {
      if forceForm {
         parsedForm, perr := url.ParseQuery(bodyBytes.String())
         if perr != nil {
            return nil, fmt.Errorf("failed to parse body as form-encoded: %w", perr)
         }
         reqData.HasFormBody = true
         for k, vals := range parsedForm {
            for _, v := range vals {
               reqData.FormParams = append(reqData.FormParams, QueryParam{
                  Key:   strconv.Quote(k),
                  Value: strconv.Quote(v),
               })
            }
         }
         if _, ok := reqData.Headers["Content-Type"]; !ok {
            reqData.Headers["Content-Type"] = strconv.Quote("application/x-www-form-urlencoded")
         }
         return reqData, nil
      }

      reqData.HasBody = true
      bodyStr := bodyBytes.String()
      if indentBody {
         body := jsontext.Value(bodyBytes.Bytes())
         if err := body.Indent(jsontext.Multiline(true)); err != nil {
            return nil, fmt.Errorf("failed to indent JSON body: %w", err)
         }
         bodyStr = string(body)
      }
      reqData.Body = goStringLiteral(bodyStr)
   }

   return reqData, nil
}
