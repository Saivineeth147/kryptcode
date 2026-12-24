// Copyright 2026 Sai Vineeth Arumalla
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"fmt"
	"strings"
)

// commandFlags lists each command's flags for shell completion.
var commandFlags = map[string][]string{
	"init": {"--config"}, "run": {"--config", "--approval-timeout"}, "check": {"--config", "--json", "--read-keys"},
	"doctor": {"--config", "--agent", "--json", "--timeout"}, "env": {"--config", "--agent"},
	"exec": {"--config", "--agent", "--lock", "--lock-allow-port"}, "login": {"--config"}, "logout": {"--config"}, "ca": {"--config"}, "scan": {"--format", "--fail-on", "--min-severity", "--ignore", "--list-rules"},
	"status": {"--config", "--json", "--timeout"}, "refusals": {"--config", "--agent", "--limit", "--json"}, "why": {"--config", "--agent", "--method", "--tool", "--graphql", "--json"}, "hook": {"--config"},
	"completion": {}, "version": {},
}

func cmdCompletion(args []string) error {
	fs, _ := flags("completion")
	if err := parse(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return fmt.Errorf("usage: kryptcode completion bash|zsh|fish")
	}
	var names []string
	for _, c := range commands {
		names = append(names, c.name)
	}
	cmds := strings.Join(names, " ")
	switch fs.Arg(0) {
	case "bash":
		var cases strings.Builder
		for _, n := range names {
			fmt.Fprintf(&cases, "    %s) opts=%q ;;\n", n, strings.Join(commandFlags[n], " "))
		}
		fmt.Printf(`# kryptcode bash completion. Add to ~/.bashrc:  eval "$(kryptcode completion bash)"
_kryptcode() {
  local cur=${COMP_WORDS[COMP_CWORD]} opts
  if [ "$COMP_CWORD" -eq 1 ]; then
    COMPREPLY=($(compgen -W %q -- "$cur")); return
  fi
  case ${COMP_WORDS[1]} in
%s    *) opts="" ;;
  esac
  case $cur in
    -*) COMPREPLY=($(compgen -W "$opts" -- "$cur")) ;;
    *) COMPREPLY=($(compgen -f -- "$cur")) ;;
  esac
}
complete -F _kryptcode kryptcode
`, cmds, cases.String())
	case "zsh":
		fmt.Printf(`#compdef kryptcode
# kryptcode zsh completion. Add to ~/.zshrc:  eval "$(kryptcode completion zsh)"
_kryptcode() {
  if (( CURRENT == 2 )); then
    compadd -- %s
  else
    case $words[2] in
%s    esac
    _files
  fi
}
compdef _kryptcode kryptcode
`, cmds, zshCases(names))
	case "fish":
		fmt.Println("# kryptcode fish completion. Save as ~/.config/fish/completions/kryptcode.fish")
		fmt.Printf("complete -c kryptcode -f -n __fish_use_subcommand -a %q\n", cmds)
		for _, n := range names {
			for _, f := range commandFlags[n] {
				fmt.Printf("complete -c kryptcode -n '__fish_seen_subcommand_from %s' -l %s\n", n, strings.TrimPrefix(f, "--"))
			}
		}
	default:
		return fmt.Errorf("unknown shell %q: use bash, zsh or fish", fs.Arg(0))
	}
	return nil
}

func zshCases(names []string) string {
	var b strings.Builder
	for _, n := range names {
		if len(commandFlags[n]) > 0 {
			fmt.Fprintf(&b, "      %s) compadd -- %s ;;\n", n, strings.Join(commandFlags[n], " "))
		}
	}
	return b.String()
}
