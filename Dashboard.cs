using System;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Net;
using System.Runtime.InteropServices;
using System.Text;
using Windows.ApplicationModel;
using Windows.Data.Json;
using Windows.Networking;
using Windows.Networking.Connectivity;
using Windows.Storage;
using Windows.System;
using Windows.UI;
using Windows.UI.Xaml;
using Windows.UI.Xaml.Controls;
using Windows.UI.Xaml.Documents;
using Windows.UI.Xaml.Input;
using Windows.UI.Xaml.Media;

namespace RubyBox {
    sealed class Dashboard : Grid {
        [DllImport("rubybox.dll", CallingConvention = CallingConvention.Cdecl)]
        static extern void StartRubyBoxEx(byte[] ip, byte[] path, byte[] stateDir);
        [DllImport("rubybox.dll", CallingConvention = CallingConvention.Cdecl)]
        static extern ulong RubyBoxSeq();
        [DllImport("rubybox.dll", CallingConvention = CallingConvention.Cdecl)]
        static extern IntPtr RubyBoxSnapshot();
        [DllImport("rubybox.dll", CallingConvention = CallingConvention.Cdecl)]
        static extern void ReleaseStatus(IntPtr ptr);
        [DllImport("rubybox.dll", CallingConvention = CallingConvention.Cdecl)]
        static extern int ApprovePairing(byte[] pairId);
        [DllImport("rubybox.dll", CallingConvention = CallingConvention.Cdecl)]
        static extern int RejectPairing(byte[] pairId);
        [DllImport("rubybox.dll", CallingConvention = CallingConvention.Cdecl)]
        static extern int RevokeAllTrusted();
        [DllImport("rubybox.dll", CallingConvention = CallingConvention.Cdecl)]
        static extern void UpdateMemoryUsage(ulong usedBytes, ulong limitBytes);

        static readonly SolidColorBrush BgMain = Brush(19, 20, 32);
        static readonly SolidColorBrush BgCard = Brush(27, 29, 46);
        static readonly SolidColorBrush BgCode = Brush(21, 23, 38);
        static readonly SolidColorBrush BgPair = Brush(35, 42, 72);
        static readonly SolidColorBrush BorderSubtle = Brush(54, 58, 86);
        static readonly SolidColorBrush BorderAccent = Brush(137, 180, 250);
        static readonly SolidColorBrush AccentCoral = Brush(243, 139, 168);
        static readonly SolidColorBrush AccentMint = Brush(166, 227, 161);
        static readonly SolidColorBrush AccentSky = Brush(137, 180, 250);
        static readonly SolidColorBrush AccentAmber = Brush(249, 226, 175);
        static readonly SolidColorBrush TextPrimary = Brush(236, 240, 252);
        static readonly SolidColorBrush TextMuted = Brush(166, 173, 200);
        static readonly FontFamily MonoFont = new FontFamily("Consolas");

        readonly DispatcherTimer timer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(150) };

        readonly TextBlock modelNameText;
        readonly TextBlock statusBadgeText;
        readonly Border statusBadge;
        readonly TextBlock addressText;
        readonly TextBlock inferenceText;
        readonly TextBlock connectionText;
        readonly TextBlock memoryText;
        readonly TextBlock keyText;
        readonly Border keyBar;

        readonly Border pairOverlay;
        readonly TextBlock pairTitle;
        readonly TextBlock pairSas;
        readonly TextBlock pairTimer;
        readonly Button approveButton;
        readonly Button rejectButton;

        readonly TextBlock taskText;
        readonly TextBlock metricsText;
        readonly TextBlock errorText;
        readonly ScrollViewer codeScroll;
        readonly Paragraph codeParagraph;
        readonly Run cursorRun;

        readonly Button toggleKeyButton;
        readonly Button revokeButton;
        readonly TextBlock footerHint;

        ulong lastSeq;
        ulong lastCodeSeq;
        int tickCount;
        bool isGenerating;
        bool cursorVisible = true;
        int keyVisibilityOverride; // 0 = auto, 1 = force show, -1 = force hide
        bool keyCurrentlyVisible;
        bool lastKeyHidden;
        string activePairId = "";
        int trustedCount;
        DateTime revokeConfirmUntil = DateTime.MinValue;

        public Dashboard() {
            Background = BgMain;
            Padding = new Thickness(56, 28, 56, 28);

            RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // Header
            RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // Key bar
            RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // Pair banner
            RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // Task card
            RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) }); // Code
            RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto }); // Footer

            // Row 0: Header
            var header = new Grid { Margin = new Thickness(0, 0, 0, 12) };
            header.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            header.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });

            var leftHeader = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 14, VerticalAlignment = VerticalAlignment.Center };
            leftHeader.Children.Add(new TextBlock {
                Text = "RubyBox",
                FontSize = 30,
                Foreground = AccentCoral,
                VerticalAlignment = VerticalAlignment.Center
            });
            modelNameText = new TextBlock {
                Text = "Загрузка…",
                FontSize = 20,
                Foreground = TextMuted,
                VerticalAlignment = VerticalAlignment.Center
            };
            leftHeader.Children.Add(modelNameText);
            statusBadgeText = new TextBlock { Text = "Запуск…", FontSize = 18, Foreground = BgMain };
            statusBadge = new Border {
                Background = AccentSky,
                CornerRadius = new CornerRadius(6),
                Padding = new Thickness(12, 4, 12, 4),
                VerticalAlignment = VerticalAlignment.Center,
                Child = statusBadgeText
            };
            leftHeader.Children.Add(statusBadge);
            header.Children.Add(leftHeader);

            var rightHeader = new StackPanel { HorizontalAlignment = HorizontalAlignment.Right, VerticalAlignment = VerticalAlignment.Center, Spacing = 2 };
            addressText = new TextBlock { Text = "", FontSize = 22, FontFamily = MonoFont, Foreground = TextPrimary, HorizontalAlignment = HorizontalAlignment.Right };
            connectionText = new TextBlock { Text = "Ожидание подключения", FontSize = 16, Foreground = TextMuted, HorizontalAlignment = HorizontalAlignment.Right };
            memoryText = new TextBlock { Text = "Память: — / 1024 МиБ", FontSize = 16, FontFamily = MonoFont, Foreground = TextMuted, HorizontalAlignment = HorizontalAlignment.Right };
            rightHeader.Children.Add(addressText);
            rightHeader.Children.Add(connectionText);
            rightHeader.Children.Add(memoryText);
            inferenceText = new TextBlock { FontSize = 16, FontFamily = MonoFont, Foreground = TextMuted, HorizontalAlignment = HorizontalAlignment.Right };
            rightHeader.Children.Add(inferenceText);
            SetColumn(rightHeader, 1);
            header.Children.Add(rightHeader);
            SetRow(header, 0);
            Children.Add(header);

            // Row 1: Pairing key bar (hidden automatically after client connection)
            keyText = new TextBlock {
                Text = "",
                FontSize = 22,
                FontFamily = MonoFont,
                Foreground = AccentAmber,
                TextWrapping = TextWrapping.Wrap
            };
            keyBar = new Border {
                Background = BgCard,
                BorderBrush = BorderSubtle,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(8),
                Padding = new Thickness(16, 10, 16, 10),
                Margin = new Thickness(0, 0, 0, 12),
                Visibility = Visibility.Collapsed,
                Child = keyText
            };
            SetRow(keyBar, 1);
            Children.Add(keyBar);

            // Row 2: Pairing confirmation card (shown only when a PC calls `xbox pair`)
            pairTitle = new TextBlock { FontSize = 22, Foreground = TextPrimary, TextWrapping = TextWrapping.Wrap };
            pairSas = new TextBlock { FontSize = 44, FontFamily = MonoFont, Foreground = AccentMint };
            pairTimer = new TextBlock { FontSize = 16, Foreground = TextMuted };
            approveButton = MakeButton("Разрешить [A]", AccentMint, BgMain);
            rejectButton = MakeButton("Отклонить [B]", AccentCoral, BgMain);
            approveButton.Click += (s, e) => DoApprovePairing();
            rejectButton.Click += (s, e) => DoRejectPairing();

            var pairButtons = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 16, Margin = new Thickness(0, 8, 0, 0) };
            pairButtons.Children.Add(approveButton);
            pairButtons.Children.Add(rejectButton);

            var pairStack = new StackPanel { Spacing = 6 };
            pairStack.Children.Add(pairTitle);
            pairStack.Children.Add(pairSas);
            pairStack.Children.Add(pairTimer);
            pairStack.Children.Add(pairButtons);

            pairOverlay = new Border {
                Background = BgPair,
                BorderBrush = BorderAccent,
                BorderThickness = new Thickness(2),
                CornerRadius = new CornerRadius(10),
                Padding = new Thickness(20, 14, 20, 14),
                Margin = new Thickness(0, 0, 0, 12),
                Visibility = Visibility.Collapsed,
                Child = pairStack
            };
            SetRow(pairOverlay, 2);
            Children.Add(pairOverlay);

            // Row 3: Task card
            var taskStack = new StackPanel { Spacing = 4 };
            taskStack.Children.Add(new TextBlock { Text = "ЗАДАНИЕ", FontSize = 14, Foreground = AccentSky });
            taskText = new TextBlock {
                Text = "Отправь задачу с ПК: xbox 'Напиши метод square(n) на Ruby'",
                FontSize = 22,
                Foreground = TextPrimary,
                TextWrapping = TextWrapping.Wrap,
                MaxLines = 3
            };
            taskStack.Children.Add(taskText);
            var taskCard = new Border {
                Background = BgCard,
                BorderBrush = BorderSubtle,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(8),
                Padding = new Thickness(18, 12, 18, 12),
                Margin = new Thickness(0, 0, 0, 12),
                Child = taskStack
            };
            SetRow(taskCard, 3);
            Children.Add(taskCard);

            // Row 4: Live Ruby code output with syntax highlighting & auto-scroll
            var codeGrid = new Grid();
            codeGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            codeGrid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
            codeGrid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            var codeHeader = new Grid { Margin = new Thickness(0, 0, 0, 8) };
            codeHeader.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            codeHeader.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            codeHeader.Children.Add(new TextBlock { Text = "RUBY", FontSize = 15, FontFamily = MonoFont, Foreground = AccentCoral, VerticalAlignment = VerticalAlignment.Center });
            metricsText = new TextBlock {
                Text = "Готов к генерации",
                FontSize = 18,
                FontFamily = MonoFont,
                Foreground = TextMuted,
                HorizontalAlignment = HorizontalAlignment.Right,
                VerticalAlignment = VerticalAlignment.Center
            };
            SetColumn(metricsText, 1);
            codeHeader.Children.Add(metricsText);
            SetRow(codeHeader, 0);
            codeGrid.Children.Add(codeHeader);

            codeParagraph = new Paragraph();
            cursorRun = new Run { Text = "", Foreground = AccentMint };
            var codeBlock = new RichTextBlock {
                FontFamily = MonoFont,
                FontSize = 25,
                IsTextSelectionEnabled = false,
                TextWrapping = TextWrapping.Wrap
            };
            codeBlock.Blocks.Add(codeParagraph);
            codeScroll = new ScrollViewer {
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
                Content = codeBlock
            };
            SetRow(codeScroll, 1);
            codeGrid.Children.Add(codeScroll);

            errorText = new TextBlock {
                FontSize = 18,
                Foreground = AccentCoral,
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 8, 0, 0),
                Visibility = Visibility.Collapsed
            };
            SetRow(errorText, 2);
            codeGrid.Children.Add(errorText);

            var codeCard = new Border {
                Background = BgCode,
                BorderBrush = BorderSubtle,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(8),
                Padding = new Thickness(20, 14, 20, 14),
                Margin = new Thickness(0, 0, 0, 12),
                Child = codeGrid
            };
            SetRow(codeCard, 4);
            Children.Add(codeCard);

            // Row 5: Footer controls & gamepad hints
            var footer = new Grid();
            footer.ColumnDefinitions.Add(new ColumnDefinition { Width = GridLength.Auto });
            footer.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            var actionButtons = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 12 };
            toggleKeyButton = MakeButton("Ключ [Y]", BgCard, TextPrimary);
            revokeButton = MakeButton("Отозвать доверие [X]", BgCard, AccentCoral);
            toggleKeyButton.Click += (s, e) => ToggleKeyVisibility();
            revokeButton.Click += (s, e) => RequestOrConfirmRevoke();
            actionButtons.Children.Add(toggleKeyButton);
            actionButtons.Children.Add(revokeButton);
            footer.Children.Add(actionButtons);

            footerHint = new TextBlock {
                Text = "Не сворачивай приложение. Ключ скрывается после подключения.",
                FontSize = 16,
                Foreground = TextMuted,
                HorizontalAlignment = HorizontalAlignment.Right,
                VerticalAlignment = VerticalAlignment.Center
            };
            SetColumn(footerHint, 1);
            footer.Children.Add(footerHint);
            SetRow(footer, 5);
            Children.Add(footer);

            timer.Tick += (s, e) => OnTick();
            KeyDown += HandleKeyDown;
            Loaded += (s, e) => Start();
            Unloaded += (s, e) => timer.Stop();
        }

        static SolidColorBrush Brush(byte r, byte g, byte b) {
            return new SolidColorBrush(Color.FromArgb(255, r, g, b));
        }

        static Button MakeButton(string label, SolidColorBrush bg, SolidColorBrush fg) {
            return new Button {
                Content = label,
                FontSize = 17,
                Background = bg,
                Foreground = fg,
                BorderBrush = BorderSubtle,
                BorderThickness = new Thickness(1),
                Padding = new Thickness(14, 6, 14, 6)
            };
        }

        static bool PrivateIPv4(string host) {
            if (!IPAddress.TryParse(host, out var ip)) return false;
            var b = ip.GetAddressBytes();
            return b.Length == 4 && (b[0] == 10 || (b[0] == 192 && b[1] == 168) ||
                (b[0] == 172 && b[1] >= 16 && b[1] <= 31));
        }

        void Start() {
            try {
                var ip = NetworkInformation.GetHostNames()
                    .Where(h => h.Type == HostNameType.Ipv4 && h.IPInformation != null)
                    .Select(h => h.CanonicalName)
                    .FirstOrDefault(PrivateIPv4);
                if (ip == null) {
                    statusBadgeText.Text = "Нет сети";
                    statusBadge.Background = AccentCoral;
                    taskText.Text = "Подключи Xbox к домашней сети и перезапусти RubyBox.";
                    return;
                }
                var modelPath = Path.Combine(Package.Current.InstalledLocation.Path, "model.gguf");
                var stateDir = ApplicationData.Current.LocalFolder.Path;
                // The native engine must see the actual budget before restoring a large GGUF.
                RefreshMemory();
                StartRubyBoxEx(
                    Encoding.UTF8.GetBytes(ip + "\0"),
                    Encoding.UTF8.GetBytes(modelPath + "\0"),
                    Encoding.UTF8.GetBytes(stateDir + "\0"));
                toggleKeyButton.Focus(FocusState.Programmatic);
                timer.Start();
            } catch (Exception ex) {
                statusBadgeText.Text = "Ошибка";
                statusBadge.Background = AccentCoral;
                errorText.Text = ex.Message;
                errorText.Visibility = Visibility.Visible;
            }
        }

        void HandleKeyDown(object sender, KeyRoutedEventArgs e) {
            if (!string.IsNullOrEmpty(activePairId)) {
                if (e.Key == VirtualKey.GamepadA || e.Key == VirtualKey.Enter) {
                    DoApprovePairing();
                    e.Handled = true;
                    return;
                }
                if (e.Key == VirtualKey.GamepadB || e.Key == VirtualKey.Escape) {
                    DoRejectPairing();
                    e.Handled = true;
                    return;
                }
            }
            if (e.Key == VirtualKey.GamepadY || e.Key == VirtualKey.F2) {
                ToggleKeyVisibility();
                e.Handled = true;
            } else if (e.Key == VirtualKey.GamepadX || e.Key == VirtualKey.F8) {
                RequestOrConfirmRevoke();
                e.Handled = true;
            }
        }

        void ToggleKeyVisibility() {
            keyVisibilityOverride = keyCurrentlyVisible ? -1 : 1;
            lastSeq = 0; // force snapshot re-apply on next tick
            RefreshSnapshot();
        }

        void RequestOrConfirmRevoke() {
            if (DateTime.UtcNow <= revokeConfirmUntil) {
                revokeConfirmUntil = DateTime.MinValue;
                int n = RevokeAllTrusted();
                keyVisibilityOverride = 0;
                footerHint.Text = n >= 0
                    ? $"Доверие отозвано ({n} ПК). Показан новый ключ сессии."
                    : "Не удалось отозвать доверие.";
                revokeButton.Content = "Отозвать доверие [X]";
                lastSeq = 0;
                RefreshSnapshot();
                return;
            }
            revokeConfirmUntil = DateTime.UtcNow.AddSeconds(6);
            revokeButton.Content = "Подтвердить отзыв [X]";
            footerHint.Text = "Нажми [X] ещё раз в течение 6 с, чтобы отозвать все доверенные ПК.";
        }

        void DoApprovePairing() {
            if (string.IsNullOrEmpty(activePairId)) return;
            ApprovePairing(Encoding.UTF8.GetBytes(activePairId + "\0"));
            activePairId = "";
            keyVisibilityOverride = 0;
            lastSeq = 0;
            RefreshSnapshot();
        }

        void DoRejectPairing() {
            if (string.IsNullOrEmpty(activePairId)) return;
            RejectPairing(Encoding.UTF8.GetBytes(activePairId + "\0"));
            activePairId = "";
            lastSeq = 0;
            RefreshSnapshot();
        }

        void OnTick() {
            try {
                tickCount++;

                if (tickCount % 7 == 1) {
                    RefreshMemory();
                    if (revokeConfirmUntil != DateTime.MinValue && DateTime.UtcNow > revokeConfirmUntil) {
                        revokeConfirmUntil = DateTime.MinValue;
                        revokeButton.Content = trustedCount > 0 ? $"Отозвать доверие ({trustedCount}) [X]" : "Отозвать доверие [X]";
                        footerHint.Text = "Не сворачивай приложение. Ключ скрывается после подключения.";
                    }
                }

                if (isGenerating && tickCount % 3 == 0) {
                    cursorVisible = !cursorVisible;
                    cursorRun.Text = cursorVisible ? "▌" : " ";
                }

                ulong seq = RubyBoxSeq();
                bool needPeriodicRefresh = (tickCount % 7 == 0) && (isGenerating || !string.IsNullOrEmpty(activePairId));
                if (seq != lastSeq || needPeriodicRefresh) {
                    lastSeq = seq;
                    RefreshSnapshot();
                }
            } catch (Exception ex) {
                timer.Stop();
                statusBadgeText.Text = "Ошибка";
                statusBadge.Background = AccentCoral;
                errorText.Text = ex.Message;
                errorText.Visibility = Visibility.Visible;
            }
        }

        void RefreshMemory() {
            ulong used = MemoryManager.AppMemoryUsage;
            ulong limit = MemoryManager.AppMemoryUsageLimit;
            UpdateMemoryUsage(used, limit);
            ulong usedMiB = used >> 20;
            ulong limitMiB = limit > 0 ? (limit >> 20) : 1024UL;
            memoryText.Text = $"Память: {usedMiB} / {limitMiB} МиБ";
            double ratio = limitMiB > 0 ? (double)usedMiB / limitMiB : 0.0;
            if (ratio >= 0.90) {
                memoryText.Foreground = AccentCoral;
            } else if (ratio >= 0.78) {
                memoryText.Foreground = AccentAmber;
            } else {
                memoryText.Foreground = TextMuted;
            }
        }

        static string ReadUtf8CString(IntPtr ptr, int maxBytes) {
            int n = 0;
            while (n < maxBytes && Marshal.ReadByte(ptr, n) != 0) n++;
            var bytes = new byte[n];
            if (n > 0) Marshal.Copy(ptr, bytes, 0, n);
            return Encoding.UTF8.GetString(bytes);
        }

        static string GetString(JsonObject obj, string key) {
            if (!obj.ContainsKey(key)) return "";
            var val = obj.GetNamedValue(key);
            return val.ValueType == JsonValueType.String ? val.GetString() : "";
        }

        static double GetNumber(JsonObject obj, string key) {
            if (!obj.ContainsKey(key)) return 0;
            var val = obj.GetNamedValue(key);
            return val.ValueType == JsonValueType.Number ? val.GetNumber() : 0;
        }

        static bool GetBool(JsonObject obj, string key) {
            if (!obj.ContainsKey(key)) return false;
            var val = obj.GetNamedValue(key);
            return val.ValueType == JsonValueType.Boolean && val.GetBoolean();
        }

        void RefreshSnapshot() {
            IntPtr ptr = RubyBoxSnapshot();
            if (ptr == IntPtr.Zero) return;
            string raw;
            try {
                raw = ReadUtf8CString(ptr, 131072);
            } finally {
                ReleaseStatus(ptr);
            }

            JsonObject snap;
            if (!JsonObject.TryParse(raw, out snap)) return;

            string addr = GetString(snap, "address");
            string modelLabel = GetString(snap, "model");
            bool modelLoaded = GetBool(snap, "model_loaded");
            string key = GetString(snap, "key");
            bool keyHidden = GetBool(snap, "key_hidden");
            string connectedClient = GetString(snap, "connected_client");
            trustedCount = (int)GetNumber(snap, "trusted_count");
            string state = GetString(snap, "state");
            string statusTxt = GetString(snap, "status_text");
            string task = GetString(snap, "task");
            string code = GetString(snap, "code");
            string err = GetString(snap, "error");
            int tokens = (int)GetNumber(snap, "tokens");
            long elapsedMs = (long)GetNumber(snap, "elapsed_ms");
            double tokPerSec = GetNumber(snap, "tok_per_sec");
            ulong codeSeq = (ulong)GetNumber(snap, "code_seq");

            int threads = (int)GetNumber(snap, "threads");
            int context = (int)GetNumber(snap, "context");
            if (!string.IsNullOrEmpty(addr)) addressText.Text = addr;
            if (threads > 0) inferenceText.Text = $"CPU ×{threads}   ·   Контекст {context}";
            if (!string.IsNullOrEmpty(modelLabel)) modelNameText.Text = modelLabel;

            // Hide key automatically as soon as a client connects.
            if (keyHidden && !lastKeyHidden) {
                keyVisibilityOverride = 0;
            }
            lastKeyHidden = keyHidden;

            bool showKeyNow = !string.IsNullOrEmpty(key) && (keyVisibilityOverride != 0 ? keyVisibilityOverride > 0 : !keyHidden);
            keyCurrentlyVisible = showKeyNow;
            if (showKeyNow) {
                keyText.Text = $"Ключ сессии: {key}   (не показывай на фото · для сопряжения на ПК: xbox pair {addr.Split(':')[0]})";
                keyBar.Visibility = Visibility.Visible;
                toggleKeyButton.Content = "Скрыть ключ [Y]";
            } else {
                keyBar.Visibility = Visibility.Collapsed;
                toggleKeyButton.Content = "Показать ключ [Y]";
            }

            if (!string.IsNullOrEmpty(connectedClient)) {
                connectionText.Text = trustedCount > 0
                    ? $"Подключено: {connectedClient} · доверенных ПК: {trustedCount}"
                    : $"Подключено: {connectedClient}";
                connectionText.Foreground = AccentMint;
            } else if (trustedCount > 0) {
                connectionText.Text = $"Доверенных ПК: {trustedCount} · жду подключение";
                connectionText.Foreground = AccentSky;
            } else {
                connectionText.Text = "Ожидание подключения";
                connectionText.Foreground = TextMuted;
            }

            if (revokeConfirmUntil == DateTime.MinValue) {
                revokeButton.Content = trustedCount > 0 ? $"Отозвать доверие ({trustedCount}) [X]" : "Отозвать доверие [X]";
            }

            statusBadgeText.Text = string.IsNullOrEmpty(statusTxt) ? state : statusTxt;
            if (state == "generating" || state == "uploading") {
                statusBadge.Background = AccentSky;
            } else if (state == "done" || state == "idle") {
                statusBadge.Background = AccentMint;
            } else if (state == "cancelled" || state == "needs_model" || state == "loading") {
                statusBadge.Background = AccentAmber;
            } else if (state == "error") {
                statusBadge.Background = AccentCoral;
            } else {
                statusBadge.Background = AccentAmber;
            }

            // Pending pairing request banner
            if (snap.ContainsKey("pending_pair") && snap.GetNamedValue("pending_pair").ValueType == JsonValueType.Object) {
                var p = snap.GetNamedObject("pending_pair");
                string pid = GetString(p, "id");
                bool newlyShown = pid != activePairId;
                activePairId = pid;
                pairTitle.Text = $"Запрос сопряжения от ПК: {GetString(p, "client_name")} ({GetString(p, "client_ip")})";
                pairSas.Text = $"Код: {GetString(p, "sas")}";
                pairTimer.Text = $"Сверь код в терминале ПК · осталось {(int)GetNumber(p, "remaining_sec")} с";
                pairOverlay.Visibility = Visibility.Visible;
                if (newlyShown) {
                    approveButton.Focus(FocusState.Programmatic);
                }
            } else {
                activePairId = "";
                pairOverlay.Visibility = Visibility.Collapsed;
            }

            if (!string.IsNullOrEmpty(task)) {
                taskText.Text = task;
            } else if (!modelLoaded && state == "needs_model") {
                string ipOnly = string.IsNullOrEmpty(addr) ? "<IP>" : addr.Split(':')[0];
                taskText.Text = $"Модель GGUF ещё не загружена. На ПК выполни: xbox pair {ipOnly}  и  xbox model push model.gguf";
            } else if (state == "uploading") {
                taskText.Text = statusTxt;
            } else if (modelLoaded) {
                taskText.Text = "Отправь задачу с ПК: xbox 'Напиши метод square(n) на Ruby'";
            }

            bool nowGenerating = state == "generating";
            bool genChanged = nowGenerating != isGenerating;
            isGenerating = nowGenerating;
            if (isGenerating) {
                cursorRun.Text = cursorVisible ? "▌" : " ";
            } else {
                cursorRun.Text = "";
            }

            if (tokens > 0 || elapsedMs > 0 || isGenerating) {
                double sec = elapsedMs / 1000.0;
                metricsText.Text = string.Format(
                    CultureInfo.InvariantCulture,
                    "Время: {0:0.0} с   ·   {1} ток.   ·   {2:0.1} ток/с",
                    sec, tokens, tokPerSec);
            }

            if (codeSeq != lastCodeSeq || genChanged) {
                lastCodeSeq = codeSeq;
                RubyHighlighter.RenderInto(codeParagraph, code, cursorRun);
                codeScroll.UpdateLayout();
                codeScroll.ChangeView(null, codeScroll.ScrollableHeight, null, true);
            }

            if (!string.IsNullOrEmpty(err)) {
                errorText.Text = "Ошибка: " + err;
                errorText.Visibility = Visibility.Visible;
            } else {
                errorText.Visibility = Visibility.Collapsed;
            }
        }
    }
}
