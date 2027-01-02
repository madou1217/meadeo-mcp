// Localized display catalog for built-in MCP tools (names stay canonical on the wire).
const TOOLS = {
  "list_directory": {
    "en-US": {
      "title": "List directory",
      "desc": "List entries in a workspace directory. Path is relative to the workspace root; use \".\" for the workspace root."
    },
    "zh-CN": {
      "title": "列出目录",
      "desc": "列出工作区目录中的条目。路径相对于工作区根目录，使用 \".\" 表示工作区根目录。"
    },
    "ru-RU": {
      "title": "Просмотр каталога",
      "desc": "Показать содержимое каталога рабочей области. Путь указывается относительно корня рабочей области; \".\" — корень."
    },
    "kk-KZ": {
      "title": "Каталогты тізімдеу",
      "desc": "Жұмыс кеңістігіндегі каталог мазмұнын көрсету. Жол жұмыс кеңістігі түбіріне қатысты; \".\" — түбір."
    }
  },
  "get_file_info": {
    "en-US": {
      "title": "File info",
      "desc": "Get metadata for a file or directory at a workspace-relative path."
    },
    "zh-CN": {
      "title": "文件信息",
      "desc": "获取工作区相对路径下文件或目录的元数据。"
    },
    "ru-RU": {
      "title": "Свойства файла",
      "desc": "Получить метаданные файла или каталога по пути относительно рабочей области."
    },
    "kk-KZ": {
      "title": "Файл мәліметі",
      "desc": "Жұмыс кеңістігіне қатысты жол бойынша файл немесе каталог метадеректерін алу."
    }
  },
  "read_file": {
    "en-US": {
      "title": "Read file",
      "desc": "Read a UTF-8 text file at a workspace-relative path."
    },
    "zh-CN": {
      "title": "读取文件",
      "desc": "读取工作区相对路径下的 UTF-8 文本文件。"
    },
    "ru-RU": {
      "title": "Чтение файла",
      "desc": "Прочитать текстовый файл UTF-8 по пути относительно рабочей области."
    },
    "kk-KZ": {
      "title": "Файлды оқу",
      "desc": "Жұмыс кеңістігіне қатысты жолдағы UTF-8 мәтіндік файлды оқу."
    }
  },
  "read_multiple_files": {
    "en-US": {
      "title": "Read multiple files",
      "desc": "Read multiple workspace-relative files in one call."
    },
    "zh-CN": {
      "title": "批量读取文件",
      "desc": "一次调用读取多个工作区相对路径的文件。"
    },
    "ru-RU": {
      "title": "Чтение нескольких файлов",
      "desc": "Прочитать несколько файлов рабочей области за один вызов."
    },
    "kk-KZ": {
      "title": "Бірнеше файлды оқу",
      "desc": "Бір шақыруда жұмыс кеңістігіндегі бірнеше файлды оқу."
    }
  },
  "create_directory": {
    "en-US": {
      "title": "Create directory",
      "desc": "Create a directory at a workspace-relative path."
    },
    "zh-CN": {
      "title": "创建目录",
      "desc": "在工作区相对路径下创建目录。"
    },
    "ru-RU": {
      "title": "Создать каталог",
      "desc": "Создать каталог по пути относительно рабочей области."
    },
    "kk-KZ": {
      "title": "Каталог құру",
      "desc": "Жұмыс кеңістігіне қатысты жолда каталог құру."
    }
  },
  "write_file": {
    "en-US": {
      "title": "Write file",
      "desc": "Write or append a file at a workspace-relative path with mode rewrite or append."
    },
    "zh-CN": {
      "title": "写入文件",
      "desc": "在工作区相对路径下写入或追加文件，模式为 rewrite 或 append。"
    },
    "ru-RU": {
      "title": "Записать файл",
      "desc": "Записать или дописать файл по пути относительно рабочей области (режим rewrite или append)."
    },
    "kk-KZ": {
      "title": "Файлға жазу",
      "desc": "Жұмыс кеңістігіне қатысты жолда файлды жазу немесе қосу (rewrite немесе append режимі)."
    }
  },
  "move_file": {
    "en-US": {
      "title": "Move file",
      "desc": "Move or rename a workspace-relative file or directory."
    },
    "zh-CN": {
      "title": "移动文件",
      "desc": "移动或重命名工作区相对路径下的文件或目录。"
    },
    "ru-RU": {
      "title": "Переместить файл",
      "desc": "Переместить или переименовать файл или каталог в рабочей области."
    },
    "kk-KZ": {
      "title": "Файлды жылжыту",
      "desc": "Жұмыс кеңістігіндегі файлды немесе каталогты жылжыту немесе атын өзгерту."
    }
  },
  "edit_block": {
    "en-US": {
      "title": "Edit block",
      "desc": "Replace one exact text block in a workspace-relative file."
    },
    "zh-CN": {
      "title": "编辑代码块",
      "desc": "在工作区相对路径的文件中替换一段精确匹配的文本。"
    },
    "ru-RU": {
      "title": "Редактировать блок",
      "desc": "Заменить один точный текстовый фрагмент в файле рабочей области."
    },
    "kk-KZ": {
      "title": "Блокты өңдеу",
      "desc": "Жұмыс кеңістігіндегі файлдағы дәл сәйкес келетін бір мәтін бөлігін ауыстыру."
    }
  },
  "start_search": {
    "en-US": {
      "title": "Start search",
      "desc": "Start a filename or content search inside a workspace-relative path; poll with get_more_search_results."
    },
    "zh-CN": {
      "title": "开始搜索",
      "desc": "在工作区相对路径内按文件名或内容搜索；通过 get_more_search_results 获取更多结果。"
    },
    "ru-RU": {
      "title": "Начать поиск",
      "desc": "Запустить поиск по имени файла или содержимому в рабочей области; продолжение — get_more_search_results."
    },
    "kk-KZ": {
      "title": "Іздеуді бастау",
      "desc": "Жұмыс кеңістігінде файл атауы немесе мазмұны бойынша іздеу бастау; жалғасы — get_more_search_results."
    }
  },
  "list_searches": {
    "en-US": {
      "title": "List searches",
      "desc": "List search sessions for this workspace."
    },
    "zh-CN": {
      "title": "搜索会话列表",
      "desc": "列出当前工作区的搜索会话。"
    },
    "ru-RU": {
      "title": "Список поисков",
      "desc": "Показать сессии поиска для этой рабочей области."
    },
    "kk-KZ": {
      "title": "Іздеулер тізімі",
      "desc": "Осы жұмыс кеңістігінің іздеу сессияларын көрсету."
    }
  },
  "get_more_search_results": {
    "en-US": {
      "title": "More search results",
      "desc": "Fetch the next page of a search using search_id and cursor."
    },
    "zh-CN": {
      "title": "获取更多搜索结果",
      "desc": "通过 search_id 和 cursor 获取搜索的下一页结果。"
    },
    "ru-RU": {
      "title": "Следующие результаты поиска",
      "desc": "Получить следующую страницу поиска по search_id и cursor."
    },
    "kk-KZ": {
      "title": "Келесі іздеу нәтижелері",
      "desc": "search_id және cursor арқылы іздеудің келесі бетін алу."
    }
  },
  "stop_search": {
    "en-US": {
      "title": "Stop search",
      "desc": "Stop a running search session."
    },
    "zh-CN": {
      "title": "停止搜索",
      "desc": "停止正在运行的搜索会话。"
    },
    "ru-RU": {
      "title": "Остановить поиск",
      "desc": "Остановить запущенную сессию поиска."
    },
    "kk-KZ": {
      "title": "Іздеуді тоқтату",
      "desc": "Жұмыс істеп тұрған іздеу сессиясын тоқтату."
    }
  },
  "start_process": {
    "en-US": {
      "title": "Run command",
      "desc": "Run a shell command (bash) in a workspace-relative cwd, e.g. git/go/npm/tests or rm to delete files. Returns session_id/process_state; pass async=true for long-running commands."
    },
    "zh-CN": {
      "title": "执行命令",
      "desc": "在工作区相对目录中运行 shell 命令（bash），例如 git/go/npm/测试或 rm 删除文件。返回 session_id/process_state；长命令请传 async=true。"
    },
    "ru-RU": {
      "title": "Запустить команду",
      "desc": "Выполнить shell-команду (bash) в каталоге рабочей области: git/go/npm/тесты или rm для удаления файлов. Возвращает session_id/process_state; для долгих команд используйте async=true."
    },
    "kk-KZ": {
      "title": "Пәрменді орындау",
      "desc": "Жұмыс кеңістігіндегі каталогта shell пәрменін (bash) орындау, мысалы git/go/npm/тесттер немесе rm. session_id/process_state қайтарады; ұзақ пәрмендер үшін async=true жіберіңіз."
    }
  },
  "read_process_output": {
    "en-US": {
      "title": "Read process output",
      "desc": "Read stdout/stderr pages by session_id; repeat with offset/line_offset until eof, then inspect process_state/exit_code."
    },
    "zh-CN": {
      "title": "读取进程输出",
      "desc": "按 session_id 读取 stdout/stderr 分页；用 offset/line_offset 继续读取直到 eof，然后查看 process_state/exit_code。"
    },
    "ru-RU": {
      "title": "Чтение вывода процесса",
      "desc": "Читать страницы stdout/stderr по session_id; повторяйте с offset/line_offset до eof, затем проверьте process_state/exit_code."
    },
    "kk-KZ": {
      "title": "Процесс шығысын оқу",
      "desc": "session_id бойынша stdout/stderr беттерін оқу; eof болғанша offset/line_offset қолданыңыз, содан кейін process_state/exit_code тексеріңіз."
    }
  },
  "interact_with_process": {
    "en-US": {
      "title": "Send process input",
      "desc": "Send stdin text to a running process session or set close_stdin=true."
    },
    "zh-CN": {
      "title": "向进程发送输入",
      "desc": "向运行中的进程会话发送 stdin 文本，或设置 close_stdin=true。"
    },
    "ru-RU": {
      "title": "Ввод в процесс",
      "desc": "Отправить текст в stdin запущенного процесса или установить close_stdin=true."
    },
    "kk-KZ": {
      "title": "Процеске енгізу",
      "desc": "Жұмыс істеп тұрған процесс сессиясына stdin мәтінін жіберу немесе close_stdin=true орнату."
    }
  },
  "list_sessions": {
    "en-US": {
      "title": "List process sessions",
      "desc": "List live process sessions for this workspace."
    },
    "zh-CN": {
      "title": "进程会话列表",
      "desc": "列出当前工作区中活跃的进程会话。"
    },
    "ru-RU": {
      "title": "Список сессий процессов",
      "desc": "Показать активные сессии процессов этой рабочей области."
    },
    "kk-KZ": {
      "title": "Процесс сессиялары",
      "desc": "Осы жұмыс кеңістігіндегі белсенді процесс сессияларын көрсету."
    }
  },
  "list_processes": {
    "en-US": {
      "title": "List processes",
      "desc": "List processes owned by the live process sessions."
    },
    "zh-CN": {
      "title": "进程列表",
      "desc": "列出由活跃进程会话拥有的进程。"
    },
    "ru-RU": {
      "title": "Список процессов",
      "desc": "Показать процессы активных сессий процессов."
    },
    "kk-KZ": {
      "title": "Процестер тізімі",
      "desc": "Белсенді процесс сессияларына тиесілі процестерді көрсету."
    }
  },
  "kill_process": {
    "en-US": {
      "title": "Terminate process",
      "desc": "Terminate a process session by session_id."
    },
    "zh-CN": {
      "title": "终止进程",
      "desc": "通过 session_id 终止进程会话。"
    },
    "ru-RU": {
      "title": "Завершить процесс",
      "desc": "Завершить сессию процесса по session_id."
    },
    "kk-KZ": {
      "title": "Процесті тоқтату",
      "desc": "session_id бойынша процесс сессиясын тоқтату."
    }
  },
  "server_info": {
    "en-US": {
      "title": "Server info",
      "desc": "Running Meadeo server build, start time and capabilities."
    },
    "zh-CN": {
      "title": "服务器信息",
      "desc": "正在运行的 Meadeo 服务器版本、启动时间与能力。"
    },
    "ru-RU": {
      "title": "Информация о сервере",
      "desc": "Версия, время запуска и возможности работающего сервера Meadeo."
    },
    "kk-KZ": {
      "title": "Сервер ақпараты",
      "desc": "Жұмыс істеп тұрған Meadeo серверінің нұсқасы, іске қосылу уақыты және мүмкіндіктері."
    }
  },
  "get_profile": {
    "en-US": {
      "title": "Profile",
      "desc": "Identify the authenticated member on this connection."
    },
    "zh-CN": {
      "title": "个人资料",
      "desc": "识别当前连接上的已认证成员身份。"
    },
    "ru-RU": {
      "title": "Профиль",
      "desc": "Определить аутентифицированного пользователя этого подключения."
    },
    "kk-KZ": {
      "title": "Профиль",
      "desc": "Осы қосылымдағы аутентификацияланған мүшені анықтау."
    }
  },
  "list_devices": {
    "en-US": {
      "title": "List devices",
      "desc": "List devices owned by the authenticated subject."
    },
    "zh-CN": {
      "title": "设备列表",
      "desc": "列出已认证用户拥有的设备。"
    },
    "ru-RU": {
      "title": "Список устройств",
      "desc": "Показать устройства, принадлежащие аутентифицированному пользователю."
    },
    "kk-KZ": {
      "title": "Құрылғылар тізімі",
      "desc": "Аутентификацияланған пайдаланушыға тиесілі құрылғыларды көрсету."
    }
  },
  "list_workspaces": {
    "en-US": {
      "title": "List workspaces",
      "desc": "List authorized workspaces (workspaceId, path, label, permissions, root status) for the confirmed device."
    },
    "zh-CN": {
      "title": "工作区列表",
      "desc": "列出已确认设备的授权工作区（workspaceId、路径、标签、权限、根目录状态）。"
    },
    "ru-RU": {
      "title": "Список рабочих областей",
      "desc": "Показать авторизованные рабочие области подтверждённого устройства (workspaceId, путь, метка, права, статус корня)."
    },
    "kk-KZ": {
      "title": "Жұмыс кеңістіктері",
      "desc": "Расталған құрылғының рұқсат етілген жұмыс кеңістіктерін көрсету (workspaceId, жол, белгі, рұқсаттар, түбір күйі)."
    }
  },
  "get_device_info": {
    "en-US": {
      "title": "Device info",
      "desc": "Read platform information from a connected device."
    },
    "zh-CN": {
      "title": "设备信息",
      "desc": "读取已连接设备的平台信息。"
    },
    "ru-RU": {
      "title": "Информация об устройстве",
      "desc": "Прочитать сведения о платформе подключённого устройства."
    },
    "kk-KZ": {
      "title": "Құрылғы ақпараты",
      "desc": "Қосылған құрылғының платформалық ақпаратын оқу."
    }
  },
  "get_tool_result": {
    "en-US": {
      "title": "Get tool result",
      "desc": "Read a durable call and its confirmed result."
    },
    "zh-CN": {
      "title": "获取工具结果",
      "desc": "读取持久化调用及其已确认的结果。"
    },
    "ru-RU": {
      "title": "Результат вызова",
      "desc": "Прочитать сохранённый вызов и его подтверждённый результат."
    },
    "kk-KZ": {
      "title": "Құрал нәтижесі",
      "desc": "Сақталған шақыруды және оның расталған нәтижесін оқу."
    }
  },
  "list_remote_tool_calls": {
    "en-US": {
      "title": "List tool calls",
      "desc": "List visible durable calls."
    },
    "zh-CN": {
      "title": "工具调用列表",
      "desc": "列出可见的持久化调用记录。"
    },
    "ru-RU": {
      "title": "Список вызовов инструментов",
      "desc": "Показать доступные сохранённые вызовы."
    },
    "kk-KZ": {
      "title": "Құрал шақырулары",
      "desc": "Қолжетімді сақталған шақыруларды көрсету."
    }
  }
};

export function toolInfo(name, locale) {
  const entry = TOOLS[name];
  if (!entry) return null;
  return entry[locale] || entry['en-US'] || null;
}

export function toolTitle(name, locale, fallback) {
  const info = toolInfo(name, locale);
  return (info && info.title) || fallback || name;
}

export function toolDescription(name, locale, fallback) {
  const info = toolInfo(name, locale);
  return (info && info.desc) || fallback || '';
}

export function localizedToolList(locale) {
  return Object.keys(TOOLS).map(function (name) {
    const info = TOOLS[name][locale] || TOOLS[name]['en-US'];
    return { name: name, title: info.title, desc: info.desc };
  });
}
