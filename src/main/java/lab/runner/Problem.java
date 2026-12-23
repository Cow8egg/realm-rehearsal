package lab.runner;

/** A failure with a message that is safe to print and the exit status it leads to. */
final class Problem extends IllegalStateException {
  private static final long serialVersionUID = 1L;

  /** The contract was violated, or the lab saw an outcome it did not expect. */
  static final int VIOLATION = 1;

  /** The configuration, contract or role coverage is incomplete or wrong. Nothing was proved. */
  static final int INPUT = 2;

  /** A server or credential kept the run from finishing. */
  static final int OPERATIONAL = 4;

  final int status;

  Problem(int status, String message) {
    super(message);
    this.status = status;
  }

  static Problem input(String message) {
    return new Problem(INPUT, message);
  }

  static void require(boolean ok, String message) {
    if (!ok) throw new Problem(OPERATIONAL, message);
  }
}
