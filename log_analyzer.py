import argparse
import heapq
import json
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any


HTTP_METHODS = ("GET", "POST", "PUT", "DELETE", "OPTIONS", "HEAD")

LOG_PATTERN = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ '
    r'\[(?P<datetime>[^\]]+)\] '
    r'"(?P<request>(?:\\.|[^"])*)" '
    r'(?P<status>\d{3}) '
    r'(?P<bytes>\S+) '
    r'"(?P<referer>(?:\\.|[^"])*)" '
    r'"(?P<user_agent>(?:\\.|[^"])*)" '
    r'(?P<duration>\d+)\s*$'
)


def split_datetime(value: str) -> tuple[str, str]:
    date, separator, time = value.partition(":")

    if not separator:
        return value, ""

    return date, time


def analyze_log(log_path: Path) -> dict[str, Any]:
    total_requests = 0
    malformed_lines = 0

    method_counts = {method: 0 for method in HTTP_METHODS}
    ip_counts: Counter[str] = Counter()
    longest_requests: list[tuple[int, int, dict[str, Any]]] = []

    with log_path.open("r", encoding="utf-8", errors="replace") as log_file:
        for line_number, line in enumerate(log_file, start=1):
            total_requests += 1

            match = LOG_PATTERN.match(line)

            if match is None:
                malformed_lines += 1
                continue

            ip = match.group("ip")
            request = match.group("request")
            duration = int(match.group("duration"))
            raw_datetime = match.group("datetime")

            request_parts = request.split()

            if len(request_parts) < 2:
                malformed_lines += 1
                continue

            method = request_parts[0].upper()
            url = request_parts[1]

            ip_counts[ip] += 1

            if method in method_counts:
                method_counts[method] += 1

            date, time = split_datetime(raw_datetime)

            request_info = {
                "method": method,
                "url": url,
                "ip": ip,
                "duration": duration,
                "date": date,
                "time": time,
            }

            heap_item = (duration, -line_number, request_info)

            if len(longest_requests) < 3:
                heapq.heappush(longest_requests, heap_item)
            else:
                heapq.heappushpop(longest_requests, heap_item)

    top_ips = [
        {
            "ip": ip,
            "requests": requests,
        }
        for ip, requests in sorted(
            ip_counts.items(),
            key=lambda item: (-item[1], item[0]),
        )[:3]
    ]

    sorted_longest_requests = sorted(
        longest_requests,
        key=lambda item: (-item[0], -item[1]),
    )

    return {
        "file": str(log_path),
        "total_requests": total_requests,
        "http_methods": method_counts,
        "top_ips": top_ips,
        "top_longest_requests": [
            request_info
            for _, _, request_info in sorted_longest_requests
        ],
        "malformed_lines": malformed_lines,
    }


def find_log_files(path: Path) -> list[Path]:
    if path.is_file():
        return [path]

    if path.is_dir():
        return sorted(
            file_path
            for file_path in path.iterdir()
            if file_path.is_file()
            and file_path.suffix.lower() != ".json"
        )

    raise FileNotFoundError(f"Путь не найден: {path}")


def save_statistics(
    statistics: dict[str, Any],
    log_path: Path,
    output_directory: Path,
) -> Path:
    output_directory.mkdir(parents=True, exist_ok=True)

    output_path = output_directory / f"{log_path.name}.json"

    with output_path.open("w", encoding="utf-8") as json_file:
        json.dump(
            statistics,
            json_file,
            ensure_ascii=False,
            indent=4,
        )

    return output_path


def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Анализ access.log файлов",
    )

    parser.add_argument(
        "path",
        type=Path,
        help="Путь к лог-файлу или директории с логами",
    )

    parser.add_argument(
        "-o",
        "--output-dir",
        type=Path,
        default=Path("results"),
        help="Директория для JSON-файлов: results",
    )

    return parser.parse_args()


def main() -> int:
    arguments = parse_arguments()

    try:
        log_files = find_log_files(arguments.path)
    except FileNotFoundError as error:
        print(error, file=sys.stderr)
        return 1

    if not log_files:
        print("В указанной директории нет файлов.", file=sys.stderr)
        return 1

    exit_code = 0

    for log_path in log_files:
        try:
            statistics = analyze_log(log_path)

            json_path = save_statistics(
                statistics=statistics,
                log_path=log_path,
                output_directory=arguments.output_dir,
            )

            print(f"\nСтатистика для файла: {log_path}")
            print(json.dumps(statistics, ensure_ascii=False, indent=4))
            print(f"Результат сохранён в: {json_path}")

        except OSError as error:
            print(
                f"Не удалось обработать файл {log_path}: {error}",
                file=sys.stderr,
            )
            exit_code = 1

    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())