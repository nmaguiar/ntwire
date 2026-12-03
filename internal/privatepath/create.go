package privatepath

import "os"

// WriteNewSecret creates a file exclusively and applies the platform's
// private permissions before writing secret material.
func WriteNewSecret(path string, contents []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if err = Restrict(path, false); err == nil {
		_, err = f.Write(contents)
	}
	closeErr := f.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(path)
	}
	return err
}
