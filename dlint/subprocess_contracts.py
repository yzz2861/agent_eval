#!/usr/bin/env python

from __future__ import (
    absolute_import,
    division,
    print_function,
    unicode_literals,
)


class OptionSpec(object):
    """Description of one option understood by a program.

    ``takes_value`` describes options which consume the following argument.
    A required value is consumed even when it starts with ``-``. Optional
    values are only consumed when they can be recognized unambiguously, which
    normally means an attached value (``--color=always``).
    """

    def __init__(self, names, takes_value=False, value_optional=False,
                 value_attached_only=False, value_allows_dash=True,
                 ends_options=False):
        self.names = tuple(names)
        self.takes_value = takes_value
        self.value_optional = value_optional
        self.value_attached_only = value_attached_only
        self.value_allows_dash = value_allows_dash
        self.ends_options = ends_options

    @property
    def short_names(self):
        return tuple(name for name in self.names if not name.startswith('--'))

    @property
    def long_names(self):
        return tuple(name for name in self.names if name.startswith('--'))


class OptionSet(object):
    def __init__(self, options=()):
        self.options = list(options)
        self.long_options = {}
        self.short_options = {}

        for option in self.options:
            for name in option.long_names:
                self.long_options[name] = option
            for name in option.short_names:
                self.short_options[name] = option

    def merge(self, other):
        return OptionSet(self.options + list(other.options))

    def lookup(self, name):
        if name.startswith('--'):
            return self.long_options.get(name)
        return self.short_options.get(name)


class ProgramContract(object):
    """The command-line contract for one program.

    The registry deliberately describes each program rather than applying one
    shared option regular expression. Programs differ in whether they accept a
    terminator, whether options may follow positionals, and which options
    consume a value.
    """

    def __init__(self, name, options=(), terminator='--',
                 stop_options_at_first_positional=False,
                 allow_unknown_options=False, aliases=(),
                 positionals=(), old_style_options=False):
        self.name = name
        self.options = OptionSet(options)
        self.terminator = terminator
        self.stop_options_at_first_positional = stop_options_at_first_positional
        self.allow_unknown_options = allow_unknown_options
        self.aliases = tuple(aliases)
        self.positionals = tuple(positionals)
        self.old_style_options = old_style_options
        self.subcommands = {}
        self.parent = None

    def add_subcommand(self, contract):
        contract.parent = self
        self.subcommands[contract.name] = contract
        for alias in contract.aliases:
            self.subcommands[alias] = contract
        return contract

    def lookup_option(self, name):
        option = self.options.lookup(name)
        if option is None and self.parent is not None:
            option = self.parent.lookup_option(name)
        return option

    def supports_terminator(self, token):
        return self.terminator is not None and token == self.terminator


def flag(*names):
    return OptionSpec(names)


def valued(*names, **kwargs):
    kwargs.setdefault('takes_value', True)
    return OptionSpec(names, **kwargs)


def optional_value(*names, **kwargs):
    kwargs['takes_value'] = True
    kwargs['value_optional'] = True
    kwargs.setdefault('value_attached_only', True)
    return OptionSpec(names, **kwargs)


def _common_filesystem_options():
    return [
        flag('-f', '--force'),
        flag('-i', '--interactive'),
        flag('-n', '--no-clobber'),
        flag('-r', '-R', '--recursive'),
        flag('-v', '--verbose'),
        flag('-h', '--help'),
        flag('--version'),
        valued('-t', '--target-directory'),
        valued('-S', '--suffix'),
        optional_value('--preserve'),
        flag('--'),
    ]


def _git_contracts():
    git = ProgramContract(
        'git',
        options=[
            valued('-C'),
            valued('-c'),
            valued('--namespace'),
            valued('--config-env'),
            valued('--super-prefix'),
            valued('--shallow-file'),
            optional_value('--exec-path'),
            flag('-p', '--paginate'),
            flag('-P', '--no-pager'),
            flag('--bare'),
            flag('--no-replace-objects'),
            flag('--literal-pathspecs'),
            flag('--glob-pathspecs'),
            flag('--noglob-pathspecs'),
            flag('--icase-pathspecs'),
            flag('--no-optional-locks'),
            flag('--no-lazy-fetch'),
            flag('--html-path'),
            flag('--man-path'),
            flag('--info-path'),
            flag('--version'),
            flag('-h', '--help'),
        ],
        positionals=('command', 'arguments'),
    )

    common_commit = [
        valued('-m', '--message'),
        valued('-F', '--file'),
        valued('-C', '--reuse-message'),
        valued('-c', '--reedit-message'),
        valued('-t', '--template'),
        valued('--fixup'),
        valued('--squash'),
        valued('--author'),
        valued('--date'),
        valued('--cleanup'),
        valued('--trailer'),
        valued('--pathspec-from-file'),
        optional_value('-S', '--gpg-sign'),
        optional_value('-u', '--untracked-files'),
        flag('-a', '--all'),
        flag('--amend'),
        flag('--no-verify'),
        flag('-n'),
        flag('--dry-run'),
        flag('-s', '--signoff'),
        flag('-v', '--verbose'),
        flag('-o', '--only'),
        flag('-i', '--include'),
        flag('-p', '--patch'),
        flag('--interactive'),
        flag('--pathspec-file-nul'),
        flag('--no-gpg-sign'),
        flag('-e', '--edit'),
        flag('-q', '--quiet'),
        flag('--status'),
        flag('--porcelain'),
        flag('--long'),
        flag('-z', '--null'),
        flag('--'),
    ]

    common_log = [
        valued('-n', '--max-count'),
        valued('--skip'),
        valued('--since', '--after'),
        valued('--until', '--before'),
        valued('--author'),
        valued('--committer'),
        valued('--grep'),
        valued('-S'),
        valued('-G'),
        valued('--diff-filter'),
        valued('-U', '--unified'),
        optional_value('--format', '--pretty'),
        optional_value('--date'),
        optional_value('--decorate'),
        optional_value('-M', '--find-renames'),
        optional_value('-C', '--find-copies'),
        optional_value('--color'),
        flag('-p', '--patch'),
        flag('-m'),
        flag('--stat'),
        flag('--oneline'),
        flag('--graph'),
        flag('--no-decorate'),
        flag('--no-color'),
        flag('--name-only'),
        flag('--name-status'),
        flag('--full-diff'),
        flag('--first-parent'),
        flag('--merges'),
        flag('--no-merges'),
        flag('--reverse'),
        flag('--all'),
        flag('--branches'),
        flag('--tags'),
        flag('--remotes'),
        flag('--follow'),
        flag('--'),
    ]

    common_add = [
        flag('-A', '--all'),
        flag('-u', '--update'),
        flag('-p', '--patch'),
        flag('-n', '--dry-run'),
        flag('-f', '--force'),
        flag('-v', '--verbose'),
        flag('-N', '--intent-to-add'),
        flag('--ignore-errors'),
        flag('--ignore-missing'),
        flag('--refresh'),
        flag('--'),
        valued('--chmod'),
        valued('--pathspec-from-file'),
        flag('--pathspec-file-nul'),
    ]

    common_checkout = [
        valued('-b'),
        valued('-B'),
        valued('--orphan'),
        valued('-t', '--track'),
        valued('--conflict'),
        valued('--pathspec-from-file'),
        flag('-f', '--force'),
        flag('-q', '--quiet'),
        flag('-m', '--merge'),
        flag('--detach'),
        flag('--no-track'),
        flag('--progress'),
        flag('--no-progress'),
        flag('--pathspec-file-nul'),
        flag('--'),
    ]

    common_status = [
        flag('-s', '--short'),
        flag('-b', '--branch'),
        flag('-z', '--null'),
        flag('--porcelain'),
        flag('--long'),
        flag('--show-stash'),
        flag('--'),
        optional_value('-u', '--untracked-files'),
        optional_value('--ignored'),
        optional_value('--column'),
        optional_value('--color'),
    ]

    common_push_pull = [
        valued('-o', '--push-option'),
        valued('--repo'),
        valued('--recurse-submodules'),
        valued('--depth'),
        valued('--reference'),
        valued('--filter'),
        valued('-b', '--branch'),
        valued('--origin'),
        valued('-c', '--config'),
        valued('--upload-pack', '--receive-pack', '--exec'),
        flag('-u', '--set-upstream'),
        flag('-f', '--force'),
        flag('--tags'),
        flag('--all'),
        flag('--delete'),
        flag('--prune'),
        flag('--mirror'),
        flag('--atomic'),
        flag('--progress'),
        flag('--no-progress'),
        flag('-v', '--verbose'),
        flag('-q', '--quiet'),
        flag('-n', '--dry-run'),
        flag('--'),
    ]

    git.add_subcommand(ProgramContract(
        'commit',
        options=common_commit,
        positionals=('pathspec',),
    ))
    git.add_subcommand(ProgramContract(
        'log',
        options=common_log,
        positionals=('revision', 'pathspec'),
    ))
    git.add_subcommand(ProgramContract(
        'show',
        options=common_log,
        positionals=('object', 'pathspec'),
    ))
    git.add_subcommand(ProgramContract(
        'diff',
        options=common_log,
        positionals=('commit', 'pathspec'),
    ))
    git.add_subcommand(ProgramContract(
        'add',
        options=common_add,
        positionals=('pathspec',),
    ))
    git.add_subcommand(ProgramContract(
        'checkout',
        options=common_checkout,
        positionals=('branch-or-path',),
    ))
    git.add_subcommand(ProgramContract(
        'switch',
        options=common_checkout,
        positionals=('branch',),
    ))
    git.add_subcommand(ProgramContract(
        'restore',
        options=[
            valued('-s', '--source'),
            flag('--staged'),
            flag('--worktree'),
            flag('-q', '--quiet'),
            flag('-p', '--patch'),
            flag('--'),
        ],
        positionals=('pathspec',),
    ))
    git.add_subcommand(ProgramContract(
        'status',
        options=common_status,
        positionals=('pathspec',),
    ))
    git.add_subcommand(ProgramContract(
        'push',
        options=common_push_pull,
        positionals=('repository', 'refspec'),
    ))
    git.add_subcommand(ProgramContract(
        'pull',
        options=common_push_pull,
        positionals=('repository', 'refspec'),
    ))
    git.add_subcommand(ProgramContract(
        'fetch',
        options=common_push_pull,
        positionals=('repository', 'refspec'),
    ))
    git.add_subcommand(ProgramContract(
        'clone',
        options=common_push_pull + [
            valued('-j', '--jobs'),
            flag('--bare'),
            flag('--mirror'),
            flag('--no-checkout'),
        ],
        positionals=('repository', 'directory'),
    ))
    git.add_subcommand(ProgramContract(
        'grep',
        options=[
            valued('-e', '--regexp'),
            valued('-f', '--file'),
            flag('-i', '--ignore-case'),
            flag('-n', '--line-number'),
            flag('-l', '--files-with-matches'),
            flag('-L', '--files-without-match'),
            flag('-v', '--invert-match'),
            flag('-w', '--word-regexp'),
            flag('-E', '--extended-regexp'),
            flag('-F', '--fixed-strings'),
            flag('-P', '--perl-regexp'),
            flag('-c', '--count'),
            flag('--'),
        ],
        positionals=('pattern', 'pathspec'),
    ))
    git.add_subcommand(ProgramContract(
        'config',
        options=[
            valued('-f', '--file'),
            valued('--type'),
            flag('--get'),
            flag('--get-all'),
            flag('--get-regexp'),
            flag('--unset'),
            flag('--unset-all'),
            flag('--add'),
            flag('--replace-all'),
            flag('--list'),
            flag('--global'),
            flag('--system'),
            flag('--local'),
            flag('--show-origin'),
            flag('--'),
        ],
        positionals=('name', 'value'),
    ))
    git.add_subcommand(ProgramContract(
        'rev-parse',
        options=[
            flag('--verify'),
            flag('--quiet'),
            flag('--short'),
            flag('--symbolic'),
            flag('--show-toplevel'),
            flag('--git-dir'),
            flag('--show-prefix'),
            flag('--'),
        ],
        positionals=('revision',),
    ))
    git.add_subcommand(ProgramContract(
        'branch',
        options=[
            valued('--contains'),
            valued('--merged'),
            valued('--no-merged'),
            valued('--points-at'),
            valued('--sort'),
            valued('--format'),
            flag('-a', '--all'),
            flag('-r', '--remotes'),
            flag('-v', '--verbose'),
            flag('-d', '--delete'),
            flag('-D'),
            flag('-m', '--move'),
            flag('-M'),
            flag('--list'),
            flag('--show-current'),
            flag('--'),
        ],
        positionals=('branch',),
    ))
    git.add_subcommand(ProgramContract(
        'tag',
        options=[
            valued('-m', '--message'),
            valued('-F', '--file'),
            valued('-u', '--local-user'),
            valued('--cleanup'),
            flag('-a', '--annotate'),
            flag('-s', '--sign'),
            flag('-d', '--delete'),
            flag('-l', '--list'),
            flag('-v', '--verify'),
            flag('--'),
        ],
        positionals=('tagname', 'commit'),
    ))
    git.add_subcommand(ProgramContract(
        'rm',
        options=[
            flag('-r'),
            flag('-f', '--force'),
            flag('--cached'),
            flag('-n', '--dry-run'),
            flag('-q', '--quiet'),
            flag('--'),
        ],
        positionals=('pathspec',),
    ))
    git.add_subcommand(ProgramContract(
        'mv',
        options=[
            flag('-f', '--force'),
            flag('-k'),
            flag('-n', '--dry-run'),
            flag('-v', '--verbose'),
            flag('--'),
        ],
        positionals=('source', 'destination'),
    ))
    git.add_subcommand(ProgramContract(
        'reset',
        options=[
            flag('--soft'),
            flag('--mixed'),
            flag('--hard'),
            flag('--merge'),
            flag('--keep'),
            flag('-q', '--quiet'),
            flag('-p', '--patch'),
            flag('--'),
        ],
        positionals=('commit', 'pathspec'),
    ))

    fallback = ProgramContract(
        'custom',
        options=[
            valued('-m', '--message'),
            valued('-o', '--output'),
            valued('-f', '--file'),
            valued('-C'),
            valued('-c'),
            valued('--format'),
            optional_value('--color'),
            flag('-a', '--all'),
            flag('-n', '--dry-run'),
            flag('-q', '--quiet'),
            flag('-v', '--verbose'),
            flag('-h', '--help'),
            flag('--version'),
            flag('--'),
        ],
        positionals=('arguments',),
    )
    git.add_subcommand(fallback)

    return git


def _program_contracts():
    contracts = {}

    def register(contract):
        contracts[contract.name] = contract
        for alias in contract.aliases:
            contracts[alias] = contract
        return contract

    register(_git_contracts())

    register(ProgramContract(
        'grep',
        options=[
            valued('-e', '--regexp'),
            valued('-f', '--file'),
            valued('-m', '--max-count'),
            valued('-A', '--after-context'),
            valued('-B', '--before-context'),
            valued('-C', '--context'),
            valued('-d', '--directories'),
            valued('-D', '--devices'),
            valued('--exclude'),
            valued('--exclude-from'),
            valued('--exclude-dir'),
            valued('--include'),
            valued('--label'),
            valued('--binary-files'),
            optional_value('--color', '--colour'),
            flag('-i', '--ignore-case'),
            flag('-n', '--line-number'),
            flag('-l', '--files-with-matches'),
            flag('-L', '--files-without-match'),
            flag('-v', '--invert-match'),
            flag('-w', '--word-regexp'),
            flag('-x', '--line-regexp'),
            flag('-E', '--extended-regexp'),
            flag('-F', '--fixed-strings'),
            flag('-G', '--basic-regexp'),
            flag('-P', '--perl-regexp'),
            flag('-c', '--count'),
            flag('-q', '--quiet'),
            flag('-s', '--no-messages'),
            flag('-r', '--recursive'),
            flag('-R', '--dereference-recursive'),
            flag('-H', '--with-filename'),
            flag('-h', '--no-filename'),
            flag('-o', '--only-matching'),
            flag('-z', '--null-data'),
            flag('--'),
        ],
        positionals=('pattern', 'file'),
    ))

    register(ProgramContract(
        'curl',
        options=[
            valued('-o', '--output'),
            valued('-H', '--header'),
            valued('-d', '--data'),
            valued('--data-raw'),
            valued('--data-binary'),
            valued('--data-urlencode'),
            valued('-X', '--request'),
            valued('-u', '--user'),
            valued('-A', '--user-agent'),
            valued('-e', '--referer'),
            valued('-b', '--cookie'),
            valued('-c', '--cookie-jar'),
            valued('-F', '--form'),
            valued('-T', '--upload-file'),
            valued('-x', '--proxy'),
            valued('-U', '--proxy-user'),
            valued('--connect-timeout'),
            valued('--max-time'),
            valued('--retry'),
            valued('--retry-delay'),
            valued('--retry-max-time'),
            valued('--cacert'),
            valued('--capath'),
            valued('--cert'),
            valued('--key'),
            valued('--resolve'),
            valued('--interface'),
            valued('--limit-rate'),
            valued('--url'),
            optional_value('-L', '--location'),
            optional_value('--max-redirs'),
            flag('-i', '--include'),
            flag('-I', '--head'),
            flag('-s', '--silent'),
            flag('-S', '--show-error'),
            flag('-f', '--fail'),
            flag('-k', '--insecure'),
            flag('-v', '--verbose'),
            flag('-g', '--globoff'),
            flag('--compressed'),
            flag('--'),
        ],
        positionals=('url',),
    ))

    register(ProgramContract(
        'wget',
        options=[
            valued('-O', '--output-document'),
            valued('-o', '--output-file'),
            valued('-a', '--append-output'),
            valued('-P', '--directory-prefix'),
            valued('-t', '--tries'),
            valued('-T', '--timeout'),
            valued('-w', '--wait'),
            valued('--user'),
            valued('--password'),
            valued('--header'),
            valued('--user-agent'),
            valued('--referer'),
            valued('--post-data'),
            valued('--post-file'),
            valued('--certificate'),
            valued('--private-key'),
            valued('--ca-certificate'),
            flag('-q', '--quiet'),
            flag('-v', '--verbose'),
            flag('-c', '--continue'),
            flag('-N', '--timestamping'),
            flag('-r', '--recursive'),
            flag('-np', '--no-parent'),
            flag('--no-check-certificate'),
            flag('--'),
        ],
        positionals=('url',),
    ))

    register(ProgramContract(
        'tar',
        old_style_options=True,
        options=[
            valued('-f', '--file'),
            valued('-C', '--directory'),
            valued('-T', '--files-from'),
            valued('-X', '--exclude-from'),
            valued('--exclude'),
            valued('--exclude-tag'),
            valued('--exclude-tag-under'),
            valued('--exclude-tag-all'),
            valued('--transform'),
            valued('--owner'),
            valued('--group'),
            valued('--mode'),
            valued('--mtime'),
            valued('--format'),
            valued('--use-compress-program'),
            flag('-c', '--create'),
            flag('-x', '--extract', '--get'),
            flag('-t', '--list'),
            flag('-r', '--append'),
            flag('-u', '--update'),
            flag('-d', '--diff', '--compare'),
            flag('-z', '--gzip', '--gunzip', '--ungzip'),
            flag('-j', '--bzip2'),
            flag('-J', '--xz'),
            flag('-v', '--verbose'),
            flag('-p', '--preserve-permissions'),
            flag('--no-same-owner'),
            flag('--no-same-permissions'),
            flag('--'),
        ],
        positionals=('archive', 'member'),
    ))

    register(ProgramContract(
        'rsync',
        options=[
            valued('-e', '--rsh'),
            valued('--rsync-path'),
            valued('--exclude'),
            valued('--exclude-from'),
            valued('--include'),
            valued('--include-from'),
            valued('--filter'),
            valued('--files-from'),
            valued('--password-file'),
            valued('--port'),
            valued('--bwlimit'),
            valued('--timeout'),
            valued('--contimeout'),
            valued('--chmod'),
            valued('--chown'),
            valued('--partial-dir'),
            valued('--temp-dir'),
            valued('--backup-dir'),
            valued('--suffix'),
            flag('-a', '--archive'),
            flag('-v', '--verbose'),
            flag('-r', '--recursive'),
            flag('-z', '--compress'),
            flag('-n', '--dry-run'),
            flag('-P', '--partial', '--progress'),
            flag('--delete'),
            flag('--'),
        ],
        positionals=('source', 'destination'),
    ))

    register(ProgramContract(
        'ssh',
        options=[
            valued('-b', '--bind-address'),
            valued('-c', '--cipher-spec'),
            valued('-D', '--dynamic-forward'),
            valued('-E', '--log-file'),
            valued('-e', '--escape-char'),
            valued('-F', '--configfile'),
            valued('-I', '--pkcs11'),
            valued('-i', '--identity'),
            valued('-J', '--jump'),
            valued('-L', '--local-forward'),
            valued('-l', '--login-name'),
            valued('-m', '--mac-spec'),
            valued('-O', '--ctl-cmd'),
            valued('-o', '--option'),
            valued('-p', '--port'),
            valued('-Q', '--query-option'),
            valued('-R', '--remote-forward'),
            valued('-S', '--ctl-path'),
            valued('-W', '--host'),
            valued('-w', '--tun'),
            flag('-4'),
            flag('-6'),
            flag('-A', '--forward-agent'),
            flag('-a', '--disable-forward-agent'),
            flag('-C', '--compress'),
            flag('-f', '--background'),
            flag('-G', '--print-config'),
            flag('-g', '--allow-remote'),
            flag('-K', '--kerberos'),
            flag('-k', '--no-kerberos'),
            flag('-N', '--no-shell'),
            flag('-n', '--dry-run'),
            flag('-q', '--quiet'),
            flag('-s', '--subsystem'),
            flag('-T', '--no-pty'),
            flag('-t', '--pty'),
            flag('-V', '--version'),
            flag('-v', '--verbose'),
            flag('-X', '--forward-x11'),
            flag('-x', '--disable-x11'),
            flag('-Y', '--forward-x11-trusted'),
            flag('-y', '--forward-x11-untrusted'),
            flag('--'),
        ],
        stop_options_at_first_positional=True,
        positionals=('destination', 'remote-command'),
    ))

    register(ProgramContract(
        'scp',
        options=[
            valued('-c', '--cipher'),
            valued('-F', '--ssh-config'),
            valued('-i', '--identity-file'),
            valued('-J', '--ssh-option'),
            valued('-l', '--limit'),
            valued('-o', '--ssh-option'),
            valued('-P', '--port'),
            valued('-S', '--program'),
            flag('-3'),
            flag('-4'),
            flag('-6'),
            flag('-B', '--batch'),
            flag('-C', '--compression'),
            flag('-p', '--preserve'),
            flag('-q', '--quiet'),
            flag('-r', '--recursive'),
            flag('-v', '--verbose'),
            flag('--'),
        ],
        stop_options_at_first_positional=True,
        positionals=('source', 'destination'),
    ))

    register(ProgramContract(
        'python', aliases=('python2', 'python3'),
        options=[
            valued('-c', ends_options=True),
            valued('-m', ends_options=True),
            valued('-W'),
            valued('-X'),
            valued('--check-hash-based-pycs'),
            flag('-B'),
            flag('-b'),
            flag('-d'),
            flag('-E'),
            flag('-h', '--help'),
            flag('-i'),
            flag('-I'),
            flag('-O'),
            flag('-OO'),
            flag('-P'),
            flag('-q'),
            flag('-R'),
            flag('-s'),
            flag('-S'),
            flag('-u'),
            flag('-v', '--version'),
            flag('--'),
        ],
        stop_options_at_first_positional=True,
        positionals=('script', 'argument'),
    ))

    register(ProgramContract(
        'node', aliases=('nodejs',),
        options=[
            valued('-e', '--eval', ends_options=True),
            valued('-p', '--print', ends_options=True),
            valued('-r', '--require'),
            valued('--import'),
            valued('--loader'),
            valued('--experimental-loader'),
            valued('--input-type'),
            valued('--title'),
            valued('--inspect-port'),
            valued('--max-old-space-size'),
            flag('-i', '--interactive'),
            flag('-v', '--version'),
            flag('-h', '--help'),
            flag('--check'),
            flag('--no-warnings'),
            flag('--trace-warnings'),
            flag('--'),
        ],
        stop_options_at_first_positional=True,
        positionals=('script', 'argument'),
    ))

    for shell in ('bash', 'sh', 'zsh', 'dash', 'ksh'):
        register(ProgramContract(
            shell,
            options=[
                valued('-c', ends_options=True),
                valued('-o'),
                valued('-O'),
                valued('--rcfile'),
                valued('--init-file'),
                flag('-e', '-u', '-x', '-v', '-n', '-f', '-i', '-l', '-s'),
                flag('--norc'),
                flag('--noprofile'),
                flag('--login'),
                flag('--posix'),
                flag('--'),
            ],
            stop_options_at_first_positional=True,
            positionals=('script', 'argument'),
        ))

    register(ProgramContract(
        'java',
        options=[
            valued('-cp', '-classpath', '--class-path'),
            valued('-p', '--module-path'),
            valued('--upgrade-module-path'),
            valued('--add-modules'),
            valued('--add-opens'),
            valued('--add-exports'),
            valued('--add-reads'),
            valued('--patch-module'),
            valued('--limit-modules'),
            valued('--enable-native-access'),
            valued('-jar', ends_options=True),
            valued('-m', '--module', ends_options=True),
            valued('-D'),
            valued('-X'),
            optional_value('--source'),
            flag('--enable-preview'),
            flag('--enable-assertions', '-ea'),
            flag('--disable-assertions', '-da'),
            flag('--version'),
            flag('-version'),
            flag('--help'),
            flag('-h'),
            flag('--'),
        ],
        stop_options_at_first_positional=True,
        positionals=('class', 'argument'),
    ))

    register(ProgramContract(
        'perl',
        options=[
            valued('-e', ends_options=True),
            valued('-E', ends_options=True),
            valued('-I'),
            valued('-M'),
            valued('-m'),
            valued('-x'),
            valued('-C'),
            valued('-W'),
            flag('-c'),
            flag('-d'),
            flag('-n'),
            flag('-p'),
            flag('-s'),
            flag('-T'),
            flag('-t'),
            flag('-U'),
            flag('-u'),
            flag('-v'),
            flag('-w'),
            flag('-X'),
            flag('--'),
        ],
        stop_options_at_first_positional=True,
        positionals=('script', 'argument'),
    ))

    register(ProgramContract(
        'ruby',
        options=[
            valued('-e', ends_options=True),
            valued('-I'),
            valued('-r'),
            valued('-C'),
            valued('-E'),
            valued('-W'),
            valued('--encoding'),
            flag('-c'),
            flag('-d', '--debug'),
            flag('-n'),
            flag('-p'),
            flag('-s'),
            flag('-S'),
            flag('-T'),
            flag('-v'),
            flag('-w'),
            flag('-W0', '-W1', '-W2'),
            flag('-x'),
            flag('--'),
        ],
        stop_options_at_first_positional=True,
        positionals=('script', 'argument'),
    ))

    register(ProgramContract(
        'php',
        options=[
            valued('-r', ends_options=True),
            valued('-f', '--file', ends_options=True),
            valued('-c'),
            valued('-d'),
            valued('-z'),
            valued('-F'),
            valued('-R'),
            valued('-B'),
            valued('-E'),
            flag('-a'),
            flag('-e'),
            flag('-h', '--help'),
            flag('-i', '--info'),
            flag('-l', '--syntax-check'),
            flag('-m'),
            flag('-n'),
            flag('-q', '--no-header'),
            flag('-s'),
            flag('-v', '--version'),
            flag('-w'),
            flag('--'),
        ],
        stop_options_at_first_positional=True,
        positionals=('script', 'argument'),
    ))

    register(ProgramContract(
        'env',
        options=[
            valued('-u', '--unset'),
            valued('-C', '--chdir'),
            valued('-S', '--split-string'),
            flag('-i', '--ignore-environment'),
            flag('-0', '--null'),
            flag('-v', '--debug'),
            flag('--'),
        ],
        positionals=('assignment', 'command', 'argument'),
    ))

    register(ProgramContract(
        'sudo',
        options=[
            valued('-u', '--user'),
            valued('-g', '--group'),
            valued('-p', '--prompt'),
            valued('-C', '--close-from'),
            valued('-D', '--chdir'),
            valued('-h', '--host'),
            valued('-r', '--role'),
            valued('-t', '--type'),
            valued('-T', '--command-timeout'),
            valued('-U', '--other-user'),
            flag('-A', '--askpass'),
            flag('-b', '--background'),
            flag('-E', '--preserve-env'),
            flag('-e', '--edit'),
            flag('-H', '--set-home'),
            flag('-i', '--login'),
            flag('-K', '--remove-timestamp'),
            flag('-k', '--reset-timestamp'),
            flag('-l', '--list'),
            flag('-n', '--non-interactive'),
            flag('-P', '--preserve-groups'),
            flag('-S', '--stdin'),
            flag('-s', '--shell'),
            flag('-V', '--version'),
            flag('-v', '--validate'),
            flag('--'),
        ],
        positionals=('command', 'argument'),
    ))

    register(ProgramContract(
        'doas',
        options=[
            valued('-a'),
            valued('-C'),
            valued('-u'),
            flag('-n'),
            flag('-s'),
            flag('--'),
        ],
        positionals=('command', 'argument'),
    ))

    register(ProgramContract(
        'nice',
        options=[
            valued('-n', '--adjustment'),
            flag('--help'),
            flag('--version'),
            flag('--'),
        ],
        positionals=('command', 'argument'),
    ))

    register(ProgramContract(
        'timeout',
        options=[
            valued('-k', '--kill-after'),
            valued('-s', '--signal'),
            flag('--preserve-status'),
            flag('--foreground'),
            flag('-v', '--verbose'),
            flag('--'),
        ],
        positionals=('duration', 'command', 'argument'),
    ))

    register(ProgramContract(
        'nohup',
        options=[
            flag('--help'),
            flag('--version'),
            flag('--'),
        ],
        positionals=('command', 'argument'),
    ))

    register(ProgramContract(
        'stdbuf',
        options=[
            valued('-i', '--input'),
            valued('-o', '--output'),
            valued('-e', '--error'),
            flag('--help'),
            flag('--version'),
            flag('--'),
        ],
        positionals=('command', 'argument'),
    ))

    register(ProgramContract(
        'xargs',
        options=[
            valued('-a', '--arg-file'),
            valued('-d', '--delimiter'),
            valued('-E', '-e', '--eof'),
            valued('-I', '-i', '--replace'),
            valued('-L', '-l', '--max-lines'),
            valued('-n', '--max-args'),
            valued('-P', '--max-procs'),
            valued('-s', '--max-chars'),
            valued('--process-slot-var'),
            flag('-0', '--null'),
            flag('-p', '--interactive'),
            flag('-r', '--no-run-if-empty'),
            flag('-t', '--verbose'),
            flag('-x', '--exit'),
            flag('--'),
        ],
        positionals=('command', 'argument'),
    ))

    for program in ('cat', 'ls', 'rm', 'cp', 'mv', 'chmod', 'chown',
                    'mkdir', 'ln', 'touch', 'install', 'stat', 'du', 'df'):
        register(ProgramContract(
            program,
            options=_common_filesystem_options(),
            positionals=('path',),
        ))

    register(ProgramContract(
        'find',
        options=[
            valued('-name'),
            valued('-iname'),
            valued('-path'),
            valued('-ipath'),
            valued('-regex'),
            valued('-iregex'),
            valued('-type'),
            valued('-xtype'),
            valued('-user'),
            valued('-group'),
            valued('-uid'),
            valued('-gid'),
            valued('-perm'),
            valued('-size'),
            valued('-mtime'),
            valued('-atime'),
            valued('-ctime'),
            valued('-mmin'),
            valued('-amin'),
            valued('-cmin'),
            valued('-newer'),
            valued('-anewer'),
            valued('-cnewer'),
            valued('-newermt'),
            valued('-newerat'),
            valued('-newerc'),
            valued('-regextype'),
            valued('-files0-from'),
            valued('-maxdepth'),
            valued('-mindepth'),
            valued('-links'),
            valued('-inum'),
            valued('-samefile'),
            valued('-fstype'),
            valued('-printf'),
            valued('-fprintf'),
            valued('-exec'),
            valued('-execdir'),
            valued('-ok'),
            valued('-okdir'),
            flag('-print'),
            flag('-print0'),
            flag('-ls'),
            flag('-delete'),
            flag('-prune'),
            flag('-quit'),
            flag('-depth'),
            flag('-H'),
            flag('-L'),
            flag('-P'),
            flag('-follow'),
            flag('-mount'),
            flag('-xdev'),
            flag('-noleaf'),
            flag('-ignore_readdir_race'),
            flag('-noignore_readdir_race'),
            flag('('),
            flag(')'),
            flag('!'),
            flag('-not'),
            flag('-a', '-and'),
            flag('-o', '-or'),
            flag(','),
        ],
        terminator=None,
        positionals=('path', 'expression'),
    ))

    register(ProgramContract(
        'sed',
        options=[
            valued('-e', '--expression'),
            valued('-f', '--file'),
            valued('-l', '--line-length'),
            optional_value('-i', '--in-place'),
            flag('-n', '--quiet', '--silent'),
            flag('-E', '-r', '--regexp-extended'),
            flag('-s', '--separate'),
            flag('-u', '--unbuffered'),
            flag('-z', '--null-data'),
            flag('--posix'),
            flag('--'),
        ],
        positionals=('script', 'file'),
    ))

    register(ProgramContract(
        'awk', aliases=('gawk', 'mawk'),
        options=[
            valued('-f', '--file'),
            valued('-v', '--assign'),
            valued('-F', '--field-separator'),
            flag('-n', '--non-decimal-data'),
            flag('--posix'),
            flag('--'),
        ],
        positionals=('program', 'file'),
    ))

    register(ProgramContract(
        'docker',
        options=[
            valued('-H', '--host'),
            valued('--config'),
            valued('-l', '--log-level'),
            valued('--tlscacert'),
            valued('--tlscert'),
            valued('--tlskey'),
            flag('--tls'),
            flag('--tlsverify'),
            flag('-D', '--debug'),
            flag('-v', '--version'),
            flag('--'),
        ],
        positionals=('command', 'argument'),
    ))
    docker = contracts['docker']
    docker.add_subcommand(ProgramContract(
        'run',
        stop_options_at_first_positional=True,
        options=[
            valued('-e', '--env'),
            valued('--env-file'),
            valued('-v', '--volume'),
            valued('--mount'),
            valued('-p', '--publish'),
            valued('--name'),
            valued('--network', '--net'),
            valued('-w', '--workdir'),
            valued('-u', '--user'),
            valued('--entrypoint'),
            valued('--restart'),
            valued('--label', '-l'),
            valued('--platform'),
            valued('--pull'),
            flag('-d', '--detach'),
            flag('-i', '--interactive'),
            flag('-t', '--tty'),
            flag('--rm'),
            flag('--privileged'),
            flag('--init'),
            flag('--'),
        ],
        positionals=('image', 'command', 'argument'),
    ))
    docker.add_subcommand(ProgramContract(
        'exec',
        stop_options_at_first_positional=True,
        options=[
            valued('-e', '--env'),
            valued('--env-file'),
            valued('-w', '--workdir'),
            valued('-u', '--user'),
            flag('-d', '--detach'),
            flag('-i', '--interactive'),
            flag('-t', '--tty'),
            flag('--privileged'),
            flag('--'),
        ],
        positionals=('container', 'command', 'argument'),
    ))
    docker.add_subcommand(ProgramContract(
        'build',
        options=[
            valued('-f', '--file'),
            valued('-t', '--tag'),
            valued('--build-arg'),
            valued('--target'),
            valued('--platform'),
            valued('--network'),
            valued('--cache-from'),
            flag('--no-cache'),
            flag('--pull'),
            flag('--rm'),
            flag('--'),
        ],
        positionals=('path',),
    ))

    register(ProgramContract(
        'kubectl', aliases=('kube',),
        options=[
            valued('--kubeconfig'),
            valued('--context'),
            valued('-n', '--namespace'),
            valued('--server', '-s'),
            valued('--token'),
            valued('--user'),
            valued('--cluster'),
            valued('--certificate-authority'),
            valued('--client-certificate'),
            valued('--client-key'),
            valued('--as'),
            valued('--as-group'),
            valued('--request-timeout'),
            valued('-v', '--v'),
            flag('--insecure-skip-tls-verify'),
            flag('--'),
        ],
        positionals=('command', 'argument'),
    ))

    register(ProgramContract(
        'npm',
        options=[
            valued('--prefix'),
            valued('--registry'),
            valued('--cache'),
            valued('--userconfig'),
            valued('--globalconfig'),
            valued('--loglevel'),
            valued('--tag'),
            valued('--workspace', '-w'),
            valued('--omit'),
            valued('--include'),
            flag('--global', '-g'),
            flag('--save', '-S'),
            flag('--save-dev', '-D'),
            flag('--save-optional', '-O'),
            flag('--save-exact', '-E'),
            flag('--no-save'),
            flag('--force', '-f'),
            flag('--legacy-peer-deps'),
            flag('--production'),
            flag('--silent'),
            flag('--quiet', '-q'),
            flag('--verbose'),
            flag('--'),
        ],
        positionals=('command', 'argument'),
    ))

    register(ProgramContract(
        'pip', aliases=('pip2', 'pip3'),
        options=[
            valued('-r', '--requirement'),
            valued('-e', '--editable'),
            valued('-i', '--index-url'),
            valued('--extra-index-url'),
            valued('-c', '--constraint'),
            valued('-t', '--target'),
            valued('--prefix'),
            valued('--root'),
            valued('--src'),
            valued('--upgrade-strategy'),
            valued('--python-version'),
            valued('--platform'),
            valued('--implementation'),
            valued('--abi'),
            valued('--trusted-host'),
            valued('--proxy'),
            valued('--retries'),
            valued('--timeout'),
            valued('--cache-dir'),
            valued('--log'),
            flag('-U', '--upgrade'),
            flag('--force-reinstall'),
            flag('--no-deps'),
            flag('--pre'),
            flag('--user'),
            flag('--no-cache-dir'),
            flag('-q', '--quiet'),
            flag('-v', '--verbose'),
            flag('--'),
        ],
        positionals=('command', 'argument'),
    ))

    register(ProgramContract(
        'cargo',
        options=[
            valued('--manifest-path'),
            valued('--target'),
            valued('--target-dir'),
            valued('--features', '-F'),
            valued('--package', '-p'),
            valued('--jobs', '-j'),
            valued('--profile'),
            valued('--config'),
            valued('-Z'),
            flag('--release'),
            flag('--all-features'),
            flag('--no-default-features'),
            flag('--locked'),
            flag('--offline'),
            flag('--frozen'),
            flag('-q', '--quiet'),
            flag('-v', '--verbose'),
            flag('--'),
        ],
        positionals=('command', 'argument'),
    ))

    register(ProgramContract(
        'go',
        options=[
            valued('-C'),
            valued('-o'),
            valued('-p'),
            valued('-tags'),
            valued('-ldflags'),
            valued('-gcflags'),
            valued('-asmflags'),
            valued('-mod'),
            valued('-modfile'),
            valued('-pkgdir'),
            valued('-toolexec'),
            valued('-overlay'),
            valued('-buildvcs'),
            flag('-a'),
            flag('-n'),
            flag('-race'),
            flag('-msan'),
            flag('-asan'),
            flag('-cover'),
            flag('-v'),
            flag('-work'),
            flag('--'),
        ],
        positionals=('command', 'argument'),
    ))

    return contracts


PROGRAM_CONTRACTS = _program_contracts()
PROGRAMS = PROGRAM_CONTRACTS
CONTRACTS = PROGRAM_CONTRACTS
REGISTRY = PROGRAM_CONTRACTS


def get_contract(program):
    """Return the registered contract for ``program``, or ``None``."""
    return PROGRAM_CONTRACTS.get(program)


def register_contract(contract, replace=True):
    """Register an explicit command-line contract."""
    if not replace and contract.name in PROGRAM_CONTRACTS:
        raise ValueError('contract already registered: {}'.format(contract.name))
    PROGRAM_CONTRACTS[contract.name] = contract
    for alias in contract.aliases:
        PROGRAM_CONTRACTS[alias] = contract
    return contract


register_program = register_contract


def program_name(command):
    """Return the executable basename used for contract lookup."""
    if not command:
        return command
    command = command.replace('\\', '/')
    command = command.rsplit('/', 1)[-1]
    if command.lower().endswith('.exe'):
        command = command[:-4]
    return command
