// Copyright 2026 The PQC-FRP Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// pqc-keygen generates an ML-DSA-65 identity key pair for PQC-FRP.
package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/fatedier/frp/pkg/transport"
)

func main() {
	dir := flag.String("dir", ".", "output directory")
	name := flag.String("name", "identity", "file name prefix; writes <name>.pqkey and <name>.pub")
	flag.Parse()

	privatePEM, publicPEM, err := transport.GeneratePQIdentity()
	if err != nil {
		fatalf("generate ML-DSA-65 key: %v", err)
	}
	privatePath := filepath.Join(*dir, *name+".pqkey")
	publicPath := filepath.Join(*dir, *name+".pub")
	if err := writeNewFile(privatePath, privatePEM, 0o600); err != nil {
		fatalf("%v", err)
	}
	if err := writeNewFile(publicPath, publicPEM, 0o644); err != nil {
		fatalf("%v", err)
	}
	fingerprint, err := transport.PQPublicKeyFingerprint(publicPEM)
	if err != nil {
		fatalf("%v", err)
	}
	fmt.Printf("private key: %s\npublic key:  %s\nfingerprint: %s\n", privatePath, publicPath, fingerprint)
}

func writeNewFile(path string, data []byte, mode os.FileMode) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return fmt.Errorf("create %s: %w", path, err)
	}
	if _, err := file.Write(data); err != nil {
		file.Close()
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("close %s: %w", path, err)
	}
	return nil
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "pqc-keygen: "+format+"\n", args...)
	os.Exit(1)
}
