package orders

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/bootdotdev/learn-web-security/internal/storage"
)

type ShippingDetails struct {
	Name       string `json:"name"`
	Address    string `json:"address"`
	City       string `json:"city"`
	Region     string `json:"region"`
	PostalCode string `json:"postalCode"`
}

type serializedShippingDetails struct {
	Name       *string `json:"name"`
	Address    *string `json:"address"`
	City       *string `json:"city"`
	Region     *string `json:"region"`
	PostalCode *string `json:"postalCode"`
}

func EncryptShippingDetails(details ShippingDetails, Keyring *storage.Keyring) (string, error) {
	plaintext, err := json.Marshal(details)
	if err != nil {
		return "", fmt.Errorf("serialize shipping details: %w", err)
	}
	encryptedText, err := Keyring.Encrypt(plaintext)
	if err != nil {
		return "", fmt.Errorf("encryption failed %v", err)
	}
	return encryptedText, nil
}

func DecryptShippingDetails(serialized string, Keyring *storage.Keyring) (ShippingDetails, error) {
	var details serializedShippingDetails

	deserialized, err := Keyring.Decrypt(serialized)
	if err != nil {
		return ShippingDetails{}, fmt.Errorf("dycryption failed: %v", err)
	}
	if err := json.Unmarshal(deserialized, &details); err != nil || details.Name == nil || details.Address == nil || details.City == nil || details.Region == nil || details.PostalCode == nil {
		return ShippingDetails{}, errors.New("invalid shipping details")
	}
	return ShippingDetails{
		Name:       *details.Name,
		Address:    *details.Address,
		City:       *details.City,
		Region:     *details.Region,
		PostalCode: *details.PostalCode,
	}, nil
}
