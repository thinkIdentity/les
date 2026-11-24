//go:build !windows

package platform

// osRegistry is a stand-in: the registry exists only on Windows.
type osRegistry struct{}

// OSRegistry returns a registry that reports ErrRegistryUnsupported.
func OSRegistry() Registry { return osRegistry{} }

func (osRegistry) Value(string, string) (RegValue, error) { return RegValue{}, ErrRegistryUnsupported }
func (osRegistry) Subkeys(string) ([]string, error)       { return nil, ErrRegistryUnsupported }
func (osRegistry) Values(string) ([]string, error)        { return nil, ErrRegistryUnsupported }
