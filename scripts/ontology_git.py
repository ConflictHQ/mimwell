"""Local Git for ontology workflows, without implicit fetches or read helpers.

Required objects must already exist locally. Explicit source publication uses
private-index plumbing. This does not make arbitrary porcelain writes or their
configured content filters safe for a native host.
"""
import os
import subprocess

_EXTRA = {'GIT_INDEX_FILE', 'GIT_AUTHOR_NAME', 'GIT_AUTHOR_EMAIL', 'GIT_AUTHOR_DATE',
          'GIT_COMMITTER_NAME', 'GIT_COMMITTER_EMAIL', 'GIT_COMMITTER_DATE'}


def run(root, *arguments, env_extra=None, **options):
    """Retain subprocess result semantics while refusing repository-triggered fetches."""
    if 'env' in options or env_extra is not None and set(env_extra) - _EXTRA:
        raise ValueError('Ontology Git accepts only explicit private-index and commit-identity overrides')
    environment = {key: value for key, value in os.environ.items() if not key.startswith('GIT_')}
    environment.update({'GIT_CONFIG_NOSYSTEM': '1', 'GIT_CONFIG_GLOBAL': os.devnull,
                        'GIT_NO_REPLACE_OBJECTS': '1', 'GIT_NO_LAZY_FETCH': '1', 'GIT_LAZY_FETCH': '0',
                        'GIT_TERMINAL_PROMPT': '0', 'GIT_OPTIONAL_LOCKS': '0', 'GIT_ATTR_NOSYSTEM': '1',
                        'LC_ALL': 'C'})
    if env_extra:
        environment.update(env_extra)
    if arguments and arguments[0] in ('diff', 'show', 'log'):
        arguments = (arguments[0], '--no-ext-diff', '--no-textconv', *arguments[1:])
    if arguments and arguments[0] in ('show', 'log'):
        arguments = (arguments[0], '--no-show-signature', *arguments[1:])
    command = ['git', '--no-replace-objects', '-c', 'core.hooksPath=' + os.devnull,
               '-c', 'core.fsmonitor=false', '-c', 'core.untrackedCache=false', '-c', 'core.quotePath=false',
               '-c', 'core.attributesFile=' + os.devnull, '-c', 'protocol.allow=never',
               '-c', 'commit.gpgsign=false', '-c', 'gc.auto=0', '-c', 'maintenance.auto=false',
               '-C', str(root), *arguments]
    options.setdefault('timeout', 15)
    return subprocess.run(command, env=environment, **options)
