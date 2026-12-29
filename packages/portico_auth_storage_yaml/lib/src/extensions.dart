import 'package:json_annotation/json_annotation.dart';
import 'package:yaml/yaml.dart';

/// Default maximum number of YAML nodes visited when converting YAML trees to
/// plain Dart collections.
const int defaultMaxYamlNodes = 50000;

class DateConverter implements JsonConverter<DateTime, String> {
  const DateConverter();

  @override
  DateTime fromJson(String timestamp) {
    return DateTime.parse(timestamp);
  }

  @override
  String toJson(DateTime date) => date.toIso8601String();
}

final class _YamlConversionState {
  final int maxNodes;
  int visitedNodes = 0;
  final Set<Object> activeAncestors = Set<Object>.identity();

  _YamlConversionState(this.maxNodes) {
    if (maxNodes <= 0) {
      throw ArgumentError.value(maxNodes, 'maxNodes', 'must be positive');
    }
  }

  void visitNode() {
    visitedNodes++;
    if (visitedNodes > maxNodes) {
      throw FormatException(
        'YAML document exceeds maximum allowed node count ($maxNodes)',
      );
    }
  }

  T enterContainer<T>(Object container, T Function() convert) {
    visitNode();
    if (!activeAncestors.add(container)) {
      throw const FormatException('Cyclic YAML alias detected');
    }
    try {
      return convert();
    } finally {
      activeAncestors.remove(container);
    }
  }

  Map<String, Object?> convertMap(YamlMap map) {
    return enterContainer(map, () {
      final result = <String, Object?>{};
      for (final MapEntry(:key, :value) in map.nodes.entries) {
        visitNode();
        final keyString = '${key.value}';
        if (value is YamlMap) {
          result[keyString] = convertMap(value);
        } else if (value is YamlList) {
          result[keyString] = convertList(value);
        } else {
          visitNode();
          result[keyString] = value.value;
        }
      }
      return result;
    });
  }

  List<Object?> convertList(YamlList list) {
    return enterContainer(list, () {
      final result = <Object?>[];
      for (final value in list.nodes) {
        if (value is YamlMap) {
          result.add(convertMap(value));
        } else if (value is YamlList) {
          result.add(convertList(value));
        } else {
          visitNode();
          result.add(value.value);
        }
      }
      return result;
    });
  }
}

extension YamlMapToMap on YamlMap {
  /// Converts this [YamlMap] into a plain Dart map while guarding against
  /// cyclic aliases and exponential alias expansion bombs.
  Map<String, Object?> toMap({int maxNodes = defaultMaxYamlNodes}) =>
      _YamlConversionState(maxNodes).convertMap(this);

  /// Converts this [YamlMap] into a plain Dart map using [defaultMaxYamlNodes].
  Map<String, Object?> get asMap => toMap();
}

extension YamlListToList on YamlList {
  /// Converts this [YamlList] into a plain Dart list while guarding against
  /// cyclic aliases and exponential alias expansion bombs.
  List<Object?> toList({int maxNodes = defaultMaxYamlNodes}) =>
      _YamlConversionState(maxNodes).convertList(this);

  /// Converts this [YamlList] into a plain Dart list using
  /// [defaultMaxYamlNodes].
  List<Object?> get asList => toList();
}
