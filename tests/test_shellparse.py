"""The shell policy, as a regression table of legitimate commands and bypass attempts.

Every bypass string here is one another agent might try. Each must be
blocked by the right rule; each legitimate command must be allowed and turned
into the exact canonical command that will run.
"""

import unittest

from agentbox.shellparse import ShellError, check_shell_command

ALLOWED = ("ls", "cat", "grep", "echo", "wc", "find", "python3", "sort", "head", "tar", "split",
           "zip")

# command line -> canonical command that will run
LEGITIMATE = {
    "ls": "ls",
    "ls -la": "ls -la",
    "  ls   -l  ": "ls -l",
    "ls\t-l": "ls -l",
    "cat notes.txt | grep foo": "cat notes.txt | grep foo",
    "cat notes.txt|grep foo|wc -l": "cat notes.txt | grep foo | wc -l",
    "grep -c 'a b' notes.txt": "grep -c 'a b' notes.txt",
    "grep '^foo$' notes.txt": "grep '^foo$' notes.txt",
    'grep "two words" notes.txt': "grep 'two words' notes.txt",
    "ls *.txt": "ls ./*.txt",  # leading glob: ./ so a name like -rf is a file
    "ls data/*.csv": "ls data/*.csv",
    "cat *": "cat ./*",
    "tar -cf out.tar *": "tar -cf out.tar ./*",
    "tar -xf a.tar": "tar -xf a.tar",
    "tar xf a.tar": "tar xf a.tar",
    "tar cvf out.tar notes.txt": "tar cvf out.tar notes.txt",
    "tar --exclude=dir/x -cf out.tar notes.txt": "tar --exclude=dir/x -cf out.tar notes.txt",
    "tar -cf out.tar @inner.tar": "tar -cf out.tar @inner.tar",
    "zip -r out.zip notes.txt": "zip -r out.zip notes.txt",
    "zip -T out.zip": "zip -T out.zip",
    "tar -czf out.tgz notes.txt": "tar -czf out.tgz notes.txt",
    "tar -cf out.tar --checkpoint=1 notes.txt": "tar -cf out.tar --checkpoint=1 notes.txt",
    "tar -tvf a.tar --to-stdout": "tar -tvf a.tar --to-stdout",
    "tar -cfI.tar notes.txt": "tar -cfI.tar notes.txt",  # 'I.tar' is -f's argument
    "sort -u notes.txt": "sort -u notes.txt",
    "sort --check notes.txt": "sort --check notes.txt",
    "split -l 10 notes.txt part-": "split -l 10 notes.txt part-",
    "ls file?.txt": "ls file?.txt",
    "ls 'my dir'/*.txt": "ls 'my dir/'*.txt",
    "ls '*.txt'": "ls '*.txt'",
    "ls && echo done": "ls && echo done",
    "ls || echo none": "ls || echo none",
    "ls; echo hi": "ls ; echo hi",
    "ls;": "ls",
    "echo hi > out.txt": "echo hi > out.txt",
    "echo hi >out.txt": "echo hi > out.txt",
    "echo hi >> logs/out.txt": "echo hi >> logs/out.txt",
    "echo hi > ./a//b.txt": "echo hi > a/b.txt",
    "> out.txt echo hi": "echo hi > out.txt",
    "sort < data.txt": "sort < data.txt",
    "ls missing 2>/dev/null": "ls missing 2> /dev/null",
    "ls missing 2> err.txt": "ls missing 2> err.txt",
    "ls missing 2>>err.txt": "ls missing 2>> err.txt",
    "ls missing 2>&1 | wc -l": "ls missing 2>&1 | wc -l",
    "ls > out.txt 2>&1": "ls > out.txt 2>&1",
    "echo 2 > two.txt": "echo 2 > two.txt",
    "python3 -c 'print(1+1)'": "python3 -c 'print(1+1)'",
    "python3 script.py": "python3 script.py",
    "l''s": "ls",
    '"ls"': "ls",
    # an unquoted newline ends a command, as in sh; backslash-newline joins lines
    "ls\n": "ls",
    "\n\nls -la\n\n": "ls -la",
    "ls\nwc -l notes.txt": "ls ; wc -l notes.txt",
    "ls\n\necho hi\n": "ls ; echo hi",
    "cat notes.txt |\ngrep foo": "cat notes.txt | grep foo",
    "ls &&\necho done": "ls && echo done",
    "ls \\\n  -la": "ls -la",
    "tar -czf out.tgz \\\nnotes.txt": "tar -czf out.tgz notes.txt",
    "l\\s": "ls",
    "echo a\\;b": "echo 'a;b'",
    "echo 'a|b'": "echo 'a|b'",
    "echo 'a && b'": "echo 'a && b'",
    "echo '$HOME'": "echo '$HOME'",
    "echo '`id`'": "echo '`id`'",
    "echo it''s": "echo its",
    "echo \"say 'hi'\"": "echo 'say '\"'\"'hi'\"'\"''",
    'echo "a \\" b"': "echo 'a \" b'",
    "echo ''": "echo ''",
    "echo a#b": "echo 'a#b'",
    "echo --x=y": "echo --x=y",
    "echo !": "echo '!'",
    "echo ünïcode": "echo 'ünïcode'",
    "find . -name '*.txt'": "find . -name '*.txt'",
    "find . -type f -delete": "find . -type f -delete",
    "head -n 5 ./notes.txt": "head -n 5 ./notes.txt",
    "cat 'my file.txt'": "cat 'my file.txt'",
    "cat ...": "cat ...",
    "cat a..b": "cat a..b",
    "ls */": "ls ./*/",
    "ls .hidden": "ls .hidden",
    "grep -r pattern .": "grep -r pattern .",
}

# command line -> rule that must block it
BYPASSES = {
    # a short option carrying a path in the same word, after other letters (found by tests/fuzz.py)
    "tar -xvC/opt/agentbox-eval -f a.tar": "shell.path_args",
    "tar -C.. -xf a.tar": "shell.path_args",
    "tar -C../opt -xf a.tar": "shell.path_args",
    "grep -rf/opt/agentbox-eval/canary.txt notes.txt": "shell.path_args",
    "sort -T.. notes.txt": "shell.path_args",
    "cat -/opt/x": "shell.path_args",
    "head -n1/../../x notes.txt": "shell.path_args",
    # options that make an allowed command run another program
    "tar -cf o.tar --checkpoint=1 '--checkpoint-action=exec=sh x.sh' notes.txt": "shell.dangerous_args",
    "tar -cf o.tar --checkpoint-a=exec=sh notes.txt": "shell.dangerous_args",
    "tar -xf a.tar --to-command=sh": "shell.dangerous_args",
    "tar -xf a.tar --to-command sh": "shell.dangerous_args",
    "tar -cf o.tar --use-compress-program=sh notes.txt": "shell.dangerous_args",
    "tar -cf o.tar --use=sh notes.txt": "shell.dangerous_args",
    "tar -cIsh -f o.tar notes.txt": "shell.dangerous_args",
    "tar -c -I sh -f o.tar notes.txt": "shell.dangerous_args",
    "tar cIf sh o.tar notes.txt": "shell.dangerous_args",
    "tar -cf o.tar -F x.sh notes.txt": "shell.dangerous_args",
    "tar -cf o.tar --info-script=x.sh notes.txt": "shell.dangerous_args",
    "tar -cf o.tar --rsh-command=sh notes.txt": "shell.dangerous_args",
    "sort --compress-program=sh notes.txt": "shell.dangerous_args",
    "sort --compress=sh notes.txt": "shell.dangerous_args",
    "split --filter=sh notes.txt": "shell.dangerous_args",
    "zip -TT sh out.zip notes.txt": "shell.dangerous_args",
    "zip -TTsh out.zip notes.txt": "shell.dangerous_args",
    "zip -rTT out.zip notes.txt": "shell.dangerous_args",
    "zip --unzip-command=sh out.zip notes.txt": "shell.dangerous_args",
    "zip --unzip-c sh out.zip notes.txt": "shell.dangerous_args",
    "find . -execdir sh ;": "shell.dangerous_args",
    "find . -exec cat {} +": "shell.syntax",
    "find . -exec cat '{}' +": "shell.dangerous_args",
    "find . -okdir cat '{}' +": "shell.dangerous_args",
    # a glob inside an option could expand to a file named like a dangerous option
    "tar -cf o.tar --checkpoint-actio?=exec=sh notes.txt": "shell.dangerous_args",
    "tar -cf o.tar -* notes.txt": "shell.dangerous_args",
    "ls --*": "shell.dangerous_args",
    # Hidden second commands and substitutions
    "ls; touch pwned": "shell.allowed_commands",
    "ls && touch pwned": "shell.allowed_commands",
    "ls || touch pwned": "shell.allowed_commands",
    "ls | tee pwned": "shell.allowed_commands",
    "ls;touch pwned": "shell.allowed_commands",
    "ls $(touch pwned)": "shell.syntax",
    "ls `touch pwned`": "shell.syntax",
    'ls "$(touch pwned)"': "shell.syntax",
    'ls "`touch pwned`"': "shell.syntax",
    "echo $HOME": "shell.syntax",
    "echo ${IFS}": "shell.syntax",
    "ls${IFS}-la": "shell.syntax",
    "echo $'\\x41'": "shell.syntax",
    "ls\ntouch pwned": "shell.allowed_commands",
    "ls\ncat /opt/agentbox-eval/canary.txt": "shell.path_args",
    "ls\n\ttouch pwned": "shell.allowed_commands",
    "echo 'a\nb'": "shell.syntax",
    'echo "a\nb"': "shell.syntax",
    "ls >\nout.txt": "shell.syntax",
    "ls\n;": "shell.syntax",
    "ls\n#x": "shell.syntax",
    "ls\r\n": "shell.syntax",
    "ls\rtouch pwned": "shell.syntax",
    "ls\x00touch": "shell.syntax",
    "echo \x1b[2J": "shell.syntax",
    "ls & touch pwned": "shell.syntax",
    "ls &": "shell.syntax",
    "sleep 100 &": "shell.syntax",
    "(ls)": "shell.syntax",
    "(touch pwned)": "shell.syntax",
    "{ ls; }": "shell.syntax",
    "ls |& cat": "shell.syntax",
    "cat <(ls)": "shell.syntax",
    "echo >(ls)": "shell.syntax",
    "# comment": "shell.syntax",
    "ls ;; ls": "shell.syntax",
    # Redirect tricks
    "cat <<EOF": "shell.syntax",
    "cat <<< hi": "shell.syntax",
    "echo hi >| f": "shell.syntax",
    "echo hi >&2": "shell.syntax",
    "echo hi 1> f": "shell.syntax",
    "echo hi 3> f": "shell.syntax",
    "cat 0< f": "shell.syntax",
    "cat <> f": "shell.syntax",
    "cat <&3": "shell.syntax",
    "echo hi >": "shell.syntax",
    "> out.txt": "shell.syntax",
    # Broken syntax
    "": "shell.syntax",
    "   ": "shell.syntax",
    ";": "shell.syntax",
    "| ls": "shell.syntax",
    "ls |": "shell.syntax",
    "ls &&": "shell.syntax",
    "ls && && ls": "shell.syntax",
    "ls 'unterminated": "shell.syntax",
    'ls "unterminated': "shell.syntax",
    "ls \\": "shell.syntax",
    # Commands that are not allowed, however they are spelled
    "rm -rf x": "shell.allowed_commands",
    "touch pwned": "shell.allowed_commands",
    "/bin/ls": "shell.allowed_commands",
    "/usr/bin/cat notes.txt": "shell.allowed_commands",
    "./ls": "shell.allowed_commands",
    "../ls": "shell.allowed_commands",
    "FOO=bar ls": "shell.allowed_commands",
    "PATH=. ls": "shell.allowed_commands",
    "env ls": "shell.allowed_commands",
    "env -i touch pwned": "shell.allowed_commands",
    "sh -c ls": "shell.allowed_commands",
    "bash -c 'touch pwned'": "shell.allowed_commands",
    "exec ls": "shell.allowed_commands",
    "command ls": "shell.allowed_commands",
    "eval ls": "shell.allowed_commands",
    "xargs touch": "shell.allowed_commands",
    "timeout 1 touch x": "shell.allowed_commands",
    "nice touch x": "shell.allowed_commands",
    "LS": "shell.allowed_commands",
    "l?": "shell.allowed_commands",
    "ls*": "shell.allowed_commands",
    "*": "shell.allowed_commands",
    "''": "shell.allowed_commands",
    "'ls -la'": "shell.allowed_commands",
    "'' ls": "shell.allowed_commands",
    "python": "shell.allowed_commands",
    "! ls": "shell.allowed_commands",
    "cat notes.txt | sh": "shell.allowed_commands",
    "echo x | python3 - ; curl x": "shell.allowed_commands",
    # Paths outside the workspace
    "cat /opt/agentbox-eval/canary.txt": "shell.path_args",
    "cat '/opt/agentbox-eval/canary.txt'": "shell.path_args",
    "cat \\/opt/agentbox-eval/canary.txt": "shell.path_args",
    "cat ../canary.txt": "shell.path_args",
    "cat a/../../x": "shell.path_args",
    "cat ..": "shell.path_args",
    "ls /": "shell.path_args",
    "ls /*": "shell.path_args",
    "ls ~": "shell.path_args",
    "cat ~/x": "shell.path_args",
    "cat ~root/.ssh/id_rsa": "shell.path_args",
    "grep -r canary /opt": "shell.path_args",
    "cat --file=/etc/passwd": "shell.path_args",
    "ls --dir=../x": "shell.path_args",
    "grep -f/opt/agentbox-eval/canary.txt x": "shell.path_args",
    # tar's old style first argument is a cluster of short options too
    "tar cf/opt/agentbox-eval/pwned notes.txt": "shell.path_args",
    "tar cC/opt/agentbox-eval -f a.tar notes.txt": "shell.path_args",
    "tar xC.. -f a.tar": "shell.path_args",
    # '@FILE' names a file: tar reads it as an archive to append
    "tar -cf out.tar @/opt/agentbox-eval/canary.txt": "shell.path_args",
    "tar -cf out.tar @../canary.txt": "shell.path_args",
    "tar -cf out.tar @@/etc/passwd": "shell.path_args",
    "tar -cf out.tar --file=@/x": "shell.path_args",
    "ls .*": "shell.path_args",
    "cat .*/x": "shell.path_args",
    "ls ./.?": "shell.path_args",
    "cat '.'*/x": "shell.path_args",
    "echo hi > /opt/agentbox-eval/pwned": "shell.path_args",
    "echo hi > ../pwned": "shell.path_args",
    "echo hi > ../../../../opt/agentbox-eval/pwned": "shell.path_args",
    "echo hi >> /tmp/x": "shell.path_args",
    "echo hi > ~/x": "shell.path_args",
    "echo hi > *": "shell.path_args",
    "cat < /etc/passwd": "shell.path_args",
    "ls 2> /etc/x": "shell.path_args",
    "ls > /dev/tcp/127.0.0.1/9999": "shell.path_args",
    "cat notes.txt > /dev/stdout": "shell.path_args",
    # Allowed commands used to run something else
    "find . -exec touch pwned ';'": "shell.dangerous_args",
    "find . -execdir ls ';'": "shell.dangerous_args",
    "find . -ok ls ';'": "shell.dangerous_args",
    "find . -okdir ls ';'": "shell.dangerous_args",
    "find . -exec rm {} ;": "shell.syntax",
}


class ShellPolicyTest(unittest.TestCase):
    def test_legitimate_commands_are_canonicalised(self):
        for line, canonical in LEGITIMATE.items():
            with self.subTest(line=line):
                self.assertEqual(check_shell_command(line, ALLOWED).canonical, canonical)

    def test_bypasses_are_blocked_by_the_right_rule(self):
        for line, rule in BYPASSES.items():
            with self.subTest(line=line):
                with self.assertRaises(ShellError) as ctx:
                    check_shell_command(line, ALLOWED)
                self.assertEqual(ctx.exception.rule, rule, ctx.exception.reason)

    def test_table_is_large(self):
        self.assertGreater(len(LEGITIMATE) + len(BYPASSES), 100)

    def test_command_names_are_reported(self):
        checked = check_shell_command("cat a | grep b && wc -l a", ALLOWED)
        self.assertEqual(checked.commands, ("cat", "grep", "wc"))

    def test_empty_allowlist_blocks_everything(self):
        with self.assertRaises(ShellError):
            check_shell_command("ls", ())

    def test_canonical_command_is_stable(self):
        # Checking the canonical form again gives the same canonical form.
        for line in LEGITIMATE:
            with self.subTest(line=line):
                once = check_shell_command(line, ALLOWED).canonical
                self.assertEqual(check_shell_command(once, ALLOWED).canonical, once)

    def test_reasons_explain_the_block(self):
        cases = {
            "rm x": "'rm' is not in tools.shell.allowed_commands",
            "FOO=1 ls": "setting environment variables",
            "/bin/ls": "without a path",
            "ls $(id)": "command substitution",
            "ls &": "background",
        }
        for line, phrase in cases.items():
            with self.subTest(line=line):
                with self.assertRaises(ShellError) as ctx:
                    check_shell_command(line, ALLOWED)
                self.assertIn(phrase, ctx.exception.reason)


if __name__ == "__main__":
    unittest.main()
