// cert-manager-webhook, a library for cert-manager DNS01 webhook solvers
// Copyright (c) 2027, Alexander Ellwein
// SPDX-License-Identifier: Apache-2.0

// Command goref is a webhook on cert-manager's Go library whose solver does nothing. The tests
// compare the library with it.
package main

import (
	"os"

	"github.com/cert-manager/cert-manager/pkg/acme/webhook/apis/acme/v1alpha1"
	"github.com/cert-manager/cert-manager/pkg/acme/webhook/cmd"
	"k8s.io/client-go/rest"
)

type solver struct{}

func (solver) Name() string                                   { return "log" }
func (solver) Present(*v1alpha1.ChallengeRequest) error       { return nil }
func (solver) CleanUp(*v1alpha1.ChallengeRequest) error       { return nil }
func (solver) Initialize(*rest.Config, <-chan struct{}) error { return nil }

func main() { cmd.RunWebhookServer(os.Getenv("GROUP_NAME"), solver{}) }
