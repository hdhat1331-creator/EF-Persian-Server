import 'package:flutter/material.dart';

/// Place beside the display name wherever a profile name is shown.
/// Pass isVerified from the API's `is_verified` field.
class VerifiedDisplayName extends StatelessWidget {
  const VerifiedDisplayName({
    super.key,
    required this.displayName,
    required this.isVerified,
    this.style,
    this.badgeSize = 17,
  });

  final String displayName;
  final bool isVerified;
  final TextStyle? style;
  final double badgeSize;

  @override
  Widget build(BuildContext context) {
    return Row(
      mainAxisSize: MainAxisSize.min,
      children: [
        Flexible(child: Text(displayName, style: style, overflow: TextOverflow.ellipsis)),
        if (isVerified) ...[
          const SizedBox(width: 4),
          Image.asset(
            'assets/verified-badge.png',
            width: badgeSize,
            height: badgeSize,
            fit: BoxFit.contain,
          ),
        ],
      ],
    );
  }
}
