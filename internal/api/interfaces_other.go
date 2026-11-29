//go:build !linux

package api

func readInterfaceTopology() interfaceTopology { return interfaceTopology{} }
