using System;
using System.Collections.Generic;
using Windows.UI;
using Windows.UI.Xaml.Documents;
using Windows.UI.Xaml.Media;

namespace RubyBox {
    enum RubyTokenKind {
        Plain,
        Keyword,
        MethodName,
        Constant,
        String,
        Symbol,
        Number,
        Comment,
        Variable,
        Operator
    }

    static class RubyHighlighter {
        static readonly HashSet<string> Keywords = new HashSet<string>(StringComparer.Ordinal) {
            "BEGIN", "END", "alias", "and", "begin", "break", "case", "class", "def", "defined?",
            "do", "else", "elsif", "end", "ensure", "false", "for", "if", "in", "module", "next",
            "nil", "not", "or", "redo", "rescue", "retry", "return", "self", "super", "then",
            "true", "undef", "unless", "until", "when", "while", "yield", "require",
            "require_relative", "include", "extend", "prepend", "attr_reader", "attr_writer",
            "attr_accessor", "private", "protected", "public", "raise", "lambda", "proc"
        };

        static readonly Dictionary<RubyTokenKind, SolidColorBrush> Brushes = new Dictionary<RubyTokenKind, SolidColorBrush> {
            { RubyTokenKind.Plain,      new SolidColorBrush(Color.FromArgb(255, 226, 232, 248)) },
            { RubyTokenKind.Keyword,    new SolidColorBrush(Color.FromArgb(255, 243, 139, 168)) },
            { RubyTokenKind.MethodName, new SolidColorBrush(Color.FromArgb(255, 137, 180, 250)) },
            { RubyTokenKind.Constant,   new SolidColorBrush(Color.FromArgb(255, 249, 226, 175)) },
            { RubyTokenKind.String,     new SolidColorBrush(Color.FromArgb(255, 166, 227, 161)) },
            { RubyTokenKind.Symbol,     new SolidColorBrush(Color.FromArgb(255, 137, 220, 235)) },
            { RubyTokenKind.Number,     new SolidColorBrush(Color.FromArgb(255, 250, 179, 135)) },
            { RubyTokenKind.Comment,    new SolidColorBrush(Color.FromArgb(255, 127, 140, 163)) },
            { RubyTokenKind.Variable,   new SolidColorBrush(Color.FromArgb(255, 203, 166, 247)) },
            { RubyTokenKind.Operator,   new SolidColorBrush(Color.FromArgb(255, 148, 226, 213)) }
        };

        public static void RenderInto(Paragraph paragraph, string code, Run cursorRun) {
            paragraph.Inlines.Clear();
            if (!string.IsNullOrEmpty(code)) {
                RubyTokenKind curKind = RubyTokenKind.Plain;
                int spanStart = 0;
                int spanLen = 0;

                Action<int, int, RubyTokenKind> push = (start, length, kind) => {
                    if (length <= 0) return;
                    if (spanLen == 0) {
                        curKind = kind;
                        spanStart = start;
                        spanLen = length;
                    } else if (kind == curKind && spanStart + spanLen == start) {
                        spanLen += length;
                    } else {
                        paragraph.Inlines.Add(new Run {
                            Text = code.Substring(spanStart, spanLen),
                            Foreground = Brushes[curKind]
                        });
                        curKind = kind;
                        spanStart = start;
                        spanLen = length;
                    }
                };

                Tokenize(code, push);

                if (spanLen > 0) {
                    paragraph.Inlines.Add(new Run {
                        Text = code.Substring(spanStart, spanLen),
                        Foreground = Brushes[curKind]
                    });
                }
            }
            if (cursorRun != null) {
                paragraph.Inlines.Add(cursorRun);
            }
        }

        static void Tokenize(string s, Action<int, int, RubyTokenKind> emit) {
            int i = 0;
            int n = s.Length;
            bool expectMethodName = false;

            while (i < n) {
                char c = s[i];

                // Whitespace
                if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
                    int start = i;
                    while (i < n && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == '\n')) i++;
                    emit(start, i - start, RubyTokenKind.Plain);
                    if (c == '\n') expectMethodName = false;
                    continue;
                }

                // Comment
                if (c == '#') {
                    int start = i;
                    while (i < n && s[i] != '\n') i++;
                    emit(start, i - start, RubyTokenKind.Comment);
                    expectMethodName = false;
                    continue;
                }

                // Single or double-quoted string
                if (c == '"' || c == '\'') {
                    int start = i;
                    char quote = c;
                    i++;
                    while (i < n) {
                        if (s[i] == '\\' && i + 1 < n) {
                            i += 2;
                            continue;
                        }
                        if (s[i] == quote) {
                            i++;
                            break;
                        }
                        i++;
                    }
                    emit(start, i - start, RubyTokenKind.String);
                    expectMethodName = false;
                    continue;
                }

                // Symbol (:name), but not :: scope operator
                if (c == ':' && i + 1 < n && IsIdentStart(s[i + 1]) && (i == 0 || s[i - 1] != ':')) {
                    int start = i;
                    i++;
                    while (i < n && IsIdentPart(s[i])) i++;
                    if (i < n && (s[i] == '?' || s[i] == '!')) i++;
                    emit(start, i - start, RubyTokenKind.Symbol);
                    expectMethodName = false;
                    continue;
                }

                // Instance / class / global variables (@x, @@x, $x)
                if ((c == '@' || c == '$') && i + 1 < n && (IsIdentStart(s[i + 1]) || s[i + 1] == '@')) {
                    int start = i;
                    i++;
                    if (c == '@' && i < n && s[i] == '@') i++;
                    while (i < n && IsIdentPart(s[i])) i++;
                    emit(start, i - start, RubyTokenKind.Variable);
                    expectMethodName = false;
                    continue;
                }

                // Number literal
                if (c >= '0' && c <= '9') {
                    int start = i;
                    i++;
                    while (i < n && (IsHexOrNumPart(s[i]) || (s[i] == '.' && i + 1 < n && s[i + 1] >= '0' && s[i + 1] <= '9'))) {
                        i++;
                    }
                    emit(start, i - start, RubyTokenKind.Number);
                    expectMethodName = false;
                    continue;
                }

                // Identifier / keyword / constant / hash key symbol
                if (IsIdentStart(c)) {
                    int start = i;
                    i++;
                    while (i < n && IsIdentPart(s[i])) i++;
                    if (i < n && (s[i] == '?' || s[i] == '!')) i++;
                    string word = s.Substring(start, i - start);

                    // Ruby hash key label: key:
                    if (i < n && s[i] == ':' && (i + 1 >= n || s[i + 1] != ':')) {
                        i++;
                        emit(start, i - start, RubyTokenKind.Symbol);
                        expectMethodName = false;
                        continue;
                    }

                    RubyTokenKind kind = RubyTokenKind.Plain;
                    if (expectMethodName) {
                        kind = RubyTokenKind.MethodName;
                        expectMethodName = false;
                    } else if (Keywords.Contains(word)) {
                        kind = RubyTokenKind.Keyword;
                        if (word == "def") expectMethodName = true;
                    } else if (word[0] >= 'A' && word[0] <= 'Z') {
                        kind = RubyTokenKind.Constant;
                    }
                    emit(start, i - start, kind);
                    continue;
                }

                // Operators / punctuation
                if (IsOperator(c)) {
                    int start = i;
                    i++;
                    emit(start, 1, RubyTokenKind.Operator);
                    continue;
                }

                emit(i, 1, RubyTokenKind.Plain);
                i++;
            }
        }

        static bool IsIdentStart(char c) {
            return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_';
        }

        static bool IsIdentPart(char c) {
            return IsIdentStart(c) || (c >= '0' && c <= '9');
        }

        static bool IsHexOrNumPart(char c) {
            return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') ||
                   c == '_' || c == 'x' || c == 'X' || c == 'b' || c == 'B' || c == 'o' || c == 'O';
        }

        static bool IsOperator(char c) {
            return c == '=' || c == '+' || c == '-' || c == '*' || c == '/' || c == '%' ||
                   c == '<' || c == '>' || c == '!' || c == '&' || c == '|' || c == '^' || c == '~';
        }
    }
}
