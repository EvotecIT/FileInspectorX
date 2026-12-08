namespace FileInspectorX;

public static partial class FileInspector
{
    private static readonly System.Runtime.CompilerServices.ConditionalWeakTable<
        ILearnedContentClassifier,
        object> LearnedClassifierLocks = new();

    private static DetectionOptions WithoutLearnedClassification(DetectionOptions options)
    {
        var copy = options.Copy();
        copy.LearnedClassificationMode = LearnedClassificationMode.Off;
        copy.LearnedClassifier = null;
        return copy;
    }

    private static ContentTypeDetectionResult? ApplyLearnedClassification(
        ContentTypeDetectionResult? deterministic,
        Stream content,
        DetectionOptions options)
    {
        var classifier = options.LearnedClassifier;
        return ApplyLearnedClassificationCore(
            deterministic,
            options,
            classifier,
            () => classifier is ICancellableLearnedContentClassifier cancellable
                ? cancellable.Predict(content, options.CancellationToken)
                : classifier!.Predict(content));
    }

    private static ContentTypeDetectionResult? ApplyLearnedClassification(
        ContentTypeDetectionResult? deterministic,
        ReadOnlyMemory<byte> content,
        DetectionOptions options)
    {
        var classifier = options.LearnedClassifier;
        return ApplyLearnedClassificationCore(
            deterministic,
            options,
            classifier,
            () => classifier is ICancellableLearnedContentClassifier cancellable
                ? cancellable.Predict(content, options.CancellationToken)
                : classifier!.Predict(content));
    }

    private static ContentTypeDetectionResult? ApplyLearnedClassificationFromPath(
        ContentTypeDetectionResult? deterministic,
        string path,
        DetectionOptions options)
    {
        if (options.LearnedClassificationMode == LearnedClassificationMode.Off)
            return deterministic;

        try
        {
            using var content = OpenReadShared(path);
            return ApplyLearnedClassification(deterministic, content, options);
        }
        catch (OutOfMemoryException)
        {
            throw;
        }
        catch (LearnedClassificationException ex)
        {
            if (options.LearnedClassificationMode == LearnedClassificationMode.Required)
                throw;
            return AttachLearnedFailure(deterministic, ex);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            if (options.LearnedClassificationMode == LearnedClassificationMode.Required)
            {
                throw new LearnedClassificationException(
                    "The required learned content classifier could not read the file.", ex);
            }
            return AttachLearnedFailure(deterministic, ex);
        }
    }

    private static ContentTypeDetectionResult? ApplyLearnedClassificationCore(
        ContentTypeDetectionResult? deterministic,
        DetectionOptions options,
        ILearnedContentClassifier? classifier,
        Func<LearnedContentPrediction> predict)
    {
        if (options.LearnedClassificationMode == LearnedClassificationMode.Off)
            return deterministic;

        if (classifier is null)
        {
            var missing = new InvalidOperationException(
                "Learned classification was enabled without an ILearnedContentClassifier.");
            if (options.LearnedClassificationMode == LearnedClassificationMode.Required)
                throw new LearnedClassificationException(missing.Message, missing);
            return AttachLearnedFailure(deterministic, missing);
        }

        try
        {
            using var timing = InspectionOperation.Current?.Measure(InspectionStage.LearnedClassification);
            var prediction = InvokeLearnedClassifier(classifier, predict, options.CancellationToken);
            return ArbitrateLearnedPrediction(deterministic, prediction);
        }
        catch (LearnedClassificationException ex)
        {
            if (options.LearnedClassificationMode == LearnedClassificationMode.Required)
                throw;
            return AttachLearnedFailure(deterministic, ex);
        }
        catch (Exception ex) when (ex is not OutOfMemoryException and not OperationCanceledException)
        {
            if (options.LearnedClassificationMode == LearnedClassificationMode.Required)
                throw new LearnedClassificationException(
                    "The required learned content classifier failed.", ex);
            return AttachLearnedFailure(deterministic, ex);
        }
    }

    private static LearnedContentPrediction InvokeLearnedClassifier(
        ILearnedContentClassifier classifier,
        Func<LearnedContentPrediction> predict,
        System.Threading.CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        if (classifier is IConcurrentLearnedContentClassifier)
            return Finish(Predict());

        var syncRoot = LearnedClassifierLocks.GetValue(classifier, static _ => new object());
        if (!cancellationToken.CanBeCanceled)
        {
            lock (syncRoot) return Predict();
        }
        bool entered = false;
        try
        {
            while (!(entered = System.Threading.Monitor.TryEnter(syncRoot, 50)))
                cancellationToken.ThrowIfCancellationRequested();
            cancellationToken.ThrowIfCancellationRequested();
            return Finish(Predict());
        }
        finally { if (entered) System.Threading.Monitor.Exit(syncRoot); }

        LearnedContentPrediction Finish(LearnedContentPrediction result)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return result;
        }

        LearnedContentPrediction Predict()
        {
            var metrics = InspectionOperation.Current?.Metrics;
            metrics?.AttemptClassifier();
            try
            {
                var result = predict();
                if (result == null) throw new InvalidOperationException("The learned classifier returned no prediction.");
                return result;
            }
            catch (Exception ex) when (ex is not OperationCanceledException and not OutOfMemoryException)
            { metrics?.FailClassifier(); throw; }
        }
    }

    private static ContentTypeDetectionResult AttachLearnedFailure(
        ContentTypeDetectionResult? deterministic,
        Exception exception)
    {
        var result = deterministic ?? CreateUnknownDetection();
        result.LearnedClassification = new LearnedClassificationEvidence
        {
            Disposition = LearnedClassificationDisposition.Failed,
            DeterministicExtension = EmptyToNull(result.Extension),
            DeterministicMimeType = EmptyToNull(result.MimeType),
            DeterministicConfidence = EmptyToNull(result.Confidence),
            DeterministicReason = EmptyToNull(result.Reason),
            Message = "provider-failed:" + exception.GetType().Name
        };
        return result;
    }

    private static ContentTypeDetectionResult ArbitrateLearnedPrediction(
        ContentTypeDetectionResult? deterministic,
        LearnedContentPrediction prediction)
    {
        if (prediction is null)
            throw new InvalidOperationException("The learned classifier returned no prediction.");

        var result = deterministic ?? CreateUnknownDetection();
        var deterministicExtension = EmptyToNull(result.Extension);
        var deterministicMime = EmptyToNull(result.MimeType);
        var deterministicConfidence = EmptyToNull(result.Confidence);
        var deterministicReason = EmptyToNull(result.Reason);
        var deterministicPrimary = CreateCandidate(result);
        var deterministicCandidates = result.Candidates;
        var deterministicAlternatives = result.Alternatives;
        var learnedExtension = NormalizeExtension(prediction.Extension);
        var learnedAgreementExtensions = GetLearnedAgreementExtensions(prediction, learnedExtension);
        var agreementExtension = FindDeterministicAgreementExtension(result, learnedAgreementExtensions);
        var learnedIsGeneric = string.IsNullOrWhiteSpace(learnedExtension) ||
                               string.Equals(learnedExtension, "unknown", StringComparison.OrdinalIgnoreCase) ||
                               string.Equals(learnedExtension, "txt", StringComparison.OrdinalIgnoreCase);

        LearnedClassificationDisposition disposition;
        string? message = null;

        if (!string.IsNullOrWhiteSpace(agreementExtension))
        {
            disposition = LearnedClassificationDisposition.Agreed;
        }
        else if (!learnedIsGeneric && CanLearnedPredictionFill(result, learnedExtension) &&
                 !string.IsNullOrWhiteSpace(learnedExtension))
        {
            result.Extension = learnedExtension!;
            result.MimeType = ResolveLearnedMimeType(
                prediction.MimeType,
                learnedExtension!,
                prediction.IsText ? deterministicMime : null);
            result.Confidence = LearnedConfidence(prediction.Probability);
            result.Score = null;
            result.Reason = "learned:" + prediction.Provider.ToLowerInvariant() + ":" + prediction.OutputLabel;
            result.ReasonDetails = "model:" + prediction.ModelId;
            result.IsDangerous = result.IsDangerous || DangerousExtensions.IsDangerous(result.Extension);
            AlignCandidatesAfterLearnedPromotion(
                result,
                deterministicPrimary,
                deterministicCandidates,
                deterministicAlternatives);
            disposition = LearnedClassificationDisposition.Promoted;
        }
        else if (IsGenericTextDetection(result) &&
                 prediction.IsText &&
                 string.IsNullOrWhiteSpace(learnedExtension))
        {
            disposition = LearnedClassificationDisposition.Supplemental;
        }
        else if (!learnedIsGeneric &&
                 !string.IsNullOrWhiteSpace(deterministicExtension) &&
                 !string.IsNullOrWhiteSpace(learnedExtension))
        {
            disposition = LearnedClassificationDisposition.Conflict;
            message = "deterministic-and-learned-disagree";
            AlignCandidatesAfterLearnedConflict(result, prediction, learnedExtension);
        }
        else
        {
            disposition = LearnedClassificationDisposition.Supplemental;
        }

        result.LearnedClassification = new LearnedClassificationEvidence
        {
            Disposition = disposition,
            Prediction = prediction,
            DeterministicExtension = deterministicExtension,
            DeterministicMimeType = deterministicMime,
            DeterministicConfidence = deterministicConfidence,
            DeterministicReason = deterministicReason,
            DeterministicAgreementExtension = agreementExtension,
            Message = message
        };
        return result;
    }

    private static ContentTypeDetectionResult ReconcileLearnedClassificationAfterAnalysis(
        ContentTypeDetectionResult result)
    {
        var evidence = result.LearnedClassification;
        if (evidence?.Prediction is null ||
            evidence.Disposition == LearnedClassificationDisposition.Failed)
        {
            return result;
        }

        if (evidence.Disposition == LearnedClassificationDisposition.Promoted)
        {
            var learnedExtension = NormalizeExtension(evidence.Prediction.Extension);
            var learnedExtensions = GetLearnedAgreementExtensions(evidence.Prediction, learnedExtension);
            var stillCarriesLearnedPrimary =
                result.Reason?.StartsWith("learned:", StringComparison.OrdinalIgnoreCase) == true;
            if (stillCarriesLearnedPrimary &&
                learnedExtensions.Any(extension =>
                    ExtensionsEquivalent(result.Extension, extension)))
            {
                return result;
            }

            if (stillCarriesLearnedPrimary)
                RestoreDeterministicMetadataAfterAnalysis(result, evidence);
            var analyzedCandidates = result.Candidates;
            var analyzedAlternatives = result.Alternatives;
            AlignCandidatesAfterLearnedPromotion(
                result,
                CreateCandidate(result),
                analyzedCandidates,
                analyzedAlternatives);
        }

        result.LearnedClassification = null;
        return ArbitrateLearnedPrediction(result, evidence.Prediction);
    }

    private static void PrepareDeterministicDetectionForAnalysis(
        ContentTypeDetectionResult result)
    {
        var evidence = result.LearnedClassification;
        if (evidence?.Prediction is null ||
            evidence.Disposition != LearnedClassificationDisposition.Promoted)
        {
            return;
        }

        var deterministicCandidates = (result.Candidates ?? Array.Empty<ContentTypeDetectionCandidate>())
            .Where(candidate =>
                candidate.Reason?.StartsWith("learned:", StringComparison.OrdinalIgnoreCase) != true)
            .ToArray();
        var deterministicPrimary = deterministicCandidates.FirstOrDefault(candidate =>
            ExtensionsEquivalent(candidate.Extension, evidence.DeterministicExtension));

        result.Extension = evidence.DeterministicExtension ?? string.Empty;
        result.MimeType = evidence.DeterministicMimeType ?? string.Empty;
        result.Confidence = evidence.DeterministicConfidence ?? string.Empty;
        result.Reason = evidence.DeterministicReason ?? string.Empty;
        result.ReasonDetails = deterministicPrimary?.ReasonDetails;
        result.Score = deterministicPrimary?.Score;
        result.IsDangerous = DangerousExtensions.IsDangerous(result.Extension);

        if (deterministicCandidates.Length == 0)
            deterministicCandidates = new[] { CreateCandidate(result) };
        result.Candidates = deterministicCandidates;
        result.Alternatives = deterministicCandidates.Skip(1).ToArray();
    }

    private static void RestoreDeterministicMetadataAfterAnalysis(
        ContentTypeDetectionResult result,
        LearnedClassificationEvidence evidence)
    {
        var analyzedCandidate = (result.Candidates ?? Array.Empty<ContentTypeDetectionCandidate>())
            .Concat(result.Alternatives ?? Array.Empty<ContentTypeDetectionCandidate>())
            .FirstOrDefault(candidate =>
                ExtensionsEquivalent(candidate.Extension, result.Extension) &&
                candidate.Reason?.StartsWith("learned:", StringComparison.OrdinalIgnoreCase) != true);
        if (analyzedCandidate is not null)
        {
            result.Confidence = analyzedCandidate.Confidence;
            result.Reason = analyzedCandidate.Reason;
            result.ReasonDetails = analyzedCandidate.ReasonDetails;
            result.Score = analyzedCandidate.Score;
            return;
        }

        var deterministicReason = string.Join(
            ";",
            (result.Reason ?? string.Empty)
                .Split(new[] { ';' }, StringSplitOptions.RemoveEmptyEntries)
                .Where(segment =>
                    !segment.StartsWith("learned:", StringComparison.OrdinalIgnoreCase) &&
                    !segment.StartsWith("model:", StringComparison.OrdinalIgnoreCase)));
        if (string.IsNullOrWhiteSpace(deterministicReason))
            deterministicReason = evidence.DeterministicReason ?? string.Empty;

        result.Reason = deterministicReason;
        result.ReasonDetails = null;
        result.Score = null;
        result.Confidence = deterministicReason.IndexOf("confirmed", StringComparison.OrdinalIgnoreCase) >= 0
            ? "High"
            : deterministicReason.IndexOf("structure", StringComparison.OrdinalIgnoreCase) >= 0
                ? "Medium"
                : evidence.DeterministicConfidence ?? result.Confidence;
    }

    private static bool IsGenericTextDetection(ContentTypeDetectionResult result)
        => string.Equals(
               NormalizeExtension(result.Extension),
               "txt",
               StringComparison.OrdinalIgnoreCase) ||
           string.Equals(
               EmptyToNull(result.MimeType),
               "text/plain",
               StringComparison.OrdinalIgnoreCase);

    private static string ResolveLearnedMimeType(
        string? learnedMimeType,
        string learnedExtension,
        string? deterministicMimeType)
    {
        var normalizedLearnedMime = EmptyToNull(learnedMimeType);
        if (normalizedLearnedMime != null)
            return normalizedLearnedMime;

        if (MimeMaps.Default.TryGetValue(learnedExtension, out var mappedMime) &&
            !string.IsNullOrWhiteSpace(mappedMime))
        {
            return mappedMime;
        }

        return deterministicMimeType ?? "application/octet-stream";
    }

    private static void AlignCandidatesAfterLearnedPromotion(
        ContentTypeDetectionResult result,
        ContentTypeDetectionCandidate deterministicPrimary,
        IReadOnlyList<ContentTypeDetectionCandidate>? deterministicCandidates,
        IReadOnlyList<ContentTypeDetectionCandidate>? deterministicAlternatives)
    {
        var candidates = new List<ContentTypeDetectionCandidate>
        {
            CreateCandidate(result)
        };

        void AddCandidate(ContentTypeDetectionCandidate candidate)
        {
            if (string.IsNullOrWhiteSpace(candidate.Extension))
                return;
            if (candidates.Any(existing => ExtensionsEquivalent(existing.Extension, candidate.Extension)))
                return;
            candidates.Add(candidate);
        }

        if (deterministicCandidates is { Count: > 0 })
        {
            AddCandidate(deterministicPrimary);
            foreach (var candidate in deterministicCandidates)
                AddCandidate(candidate);
        }
        else
        {
            AddCandidate(deterministicPrimary);
            if (deterministicAlternatives != null)
            {
                foreach (var candidate in deterministicAlternatives)
                    AddCandidate(candidate);
            }
        }

        result.Candidates = candidates;
        result.Alternatives = candidates.Skip(1).ToArray();
    }

    private static ContentTypeDetectionCandidate CreateCandidate(ContentTypeDetectionResult result)
        => new()
        {
            Extension = result.Extension,
            MimeType = result.MimeType,
            Confidence = result.Confidence,
            Reason = result.Reason,
            ReasonDetails = result.ReasonDetails,
            Score = result.Score ?? 0,
            IsDangerous = result.IsDangerous
        };

    private static void AlignCandidatesAfterLearnedConflict(
        ContentTypeDetectionResult result,
        LearnedContentPrediction prediction,
        string? learnedExtension)
    {
        var candidates = new List<ContentTypeDetectionCandidate>
        {
            CreateCandidate(result)
        };

        void AddCandidate(ContentTypeDetectionCandidate candidate)
        {
            if (string.IsNullOrWhiteSpace(candidate.Extension))
                return;
            if (candidates.Any(existing => ExtensionsEquivalent(existing.Extension, candidate.Extension)))
                return;
            candidates.Add(candidate);
        }

        if (result.Candidates != null)
        {
            foreach (var candidate in result.Candidates)
                AddCandidate(candidate);
        }

        if (!string.IsNullOrWhiteSpace(learnedExtension))
        {
            var concreteLearnedExtension = learnedExtension!;
            AddCandidate(new ContentTypeDetectionCandidate
            {
                Extension = concreteLearnedExtension,
                MimeType = ResolveLearnedMimeType(prediction.MimeType, concreteLearnedExtension, null),
                Confidence = LearnedConfidence(prediction.Probability),
                Reason = "learned:" + prediction.Provider.ToLowerInvariant() + ":" + prediction.OutputLabel,
                ReasonDetails = "model:" + prediction.ModelId,
                Score = 0,
                IsDangerous = DangerousExtensions.IsDangerous(concreteLearnedExtension)
            });
        }

        result.Candidates = candidates;
        result.Alternatives = candidates.Skip(1).ToArray();
    }

    internal static void RefreshDerivedAnalysisAfterLearnedPromotion(
        FileAnalysis analysis,
        InspectionInput input,
        ContentTypeDetectionResult result,
        DetectionOptions? options = null)
    {
        var path = options?.NameForChecks(input.Name) ?? input.Name;
        if (result.LearnedClassification?.Disposition != LearnedClassificationDisposition.Promoted)
            return;

        analysis.NameIssues = string.IsNullOrEmpty(path) ? default : AnalyzeName(path, result);
        var scriptLanguage = MapScriptLanguageFromExtension(result.Extension);
        analysis.TextSubtype = MapTextSubtypeFromExtension(result.Extension);
        analysis.Flags &= ~ContentFlags.JsLooksMinified;
        if (string.IsNullOrEmpty(scriptLanguage))
        {
            analysis.ScriptLanguage = null;
            analysis.ScriptCmdlets = null;
            analysis.Flags &= ~(ContentFlags.IsScript | ContentFlags.ScriptsPotentiallyDangerous);
            if (result.LearnedClassification?.Prediction?.IsText != true)
                analysis.TextSubtype = null;
            return;
        }

        analysis.ScriptLanguage = scriptLanguage;
        analysis.TextSubtype = scriptLanguage;
        analysis.ScriptCmdlets = null;
        analysis.Flags |= ContentFlags.IsScript;
        if (scriptLanguage is "powershell" or "javascript" or "vbscript" or "shell" or "batch")
            analysis.Flags |= ContentFlags.ScriptsPotentiallyDangerous;
        if (scriptLanguage == "javascript" &&
            LooksMinifiedJs(input,
                OperationSettings.DetectionReadBudgetBytes,
                OperationSettings.JsMinifiedMinLength,
                OperationSettings.JsMinifiedAvgLineThreshold,
                OperationSettings.JsMinifiedDensityThreshold))
        {
            analysis.Flags |= ContentFlags.JsLooksMinified;
        }
        if (scriptLanguage == "powershell")
        {
            var cmdlets = SecurityHeuristics.GetCmdlets(input,
                Math.Max(8 * 1024, Math.Min(OperationSettings.DetectionReadBudgetBytes, 512 * 1024)));
            analysis.ScriptCmdlets = cmdlets.Count > 0 ? cmdlets : null;
        }
    }

    private static ContentKind ClassifyKindWithLearnedText(ContentTypeDetectionResult? result)
    {
        var classified = KindClassifier.Classify(result);
        if (classified != ContentKind.Unknown)
            return classified;

        return result?.LearnedClassification?.Disposition == LearnedClassificationDisposition.Promoted &&
               result.LearnedClassification.Prediction?.IsText == true
            ? ContentKind.Text
            : ContentKind.Unknown;
    }

    private static string? FindDeterministicAgreementExtension(
        ContentTypeDetectionResult result,
        IReadOnlyList<string> learnedExtensions)
    {
        if (learnedExtensions.Count == 0)
            return null;

        var primaryExtension = NormalizeExtension(result.Extension);
        if (learnedExtensions.Any(extension => ExtensionsEquivalent(primaryExtension, extension)))
            return primaryExtension;

        var guessedExtension = NormalizeExtension(result.GuessedExtension);
        if (learnedExtensions.Any(extension => ExtensionsEquivalent(guessedExtension, extension)))
            return guessedExtension;

        foreach (var candidate in GetStrongAlternatives(result, primaryExtension))
        {
            if (candidate.Reason?.StartsWith("learned:", StringComparison.OrdinalIgnoreCase) == true)
                continue;
            var candidateExtension = NormalizeExtension(candidate.Extension);
            if (learnedExtensions.Any(extension => ExtensionsEquivalent(candidateExtension, extension)))
                return candidateExtension;
        }

        return null;
    }

    private static IReadOnlyList<string> GetLearnedAgreementExtensions(
        LearnedContentPrediction prediction,
        string? canonicalExtension)
    {
        var extensions = new List<string>();

        void Add(string? value)
        {
            var normalized = NormalizeExtension(value);
            if (string.IsNullOrWhiteSpace(normalized))
                return;
            if (!extensions.Contains(normalized!, StringComparer.OrdinalIgnoreCase))
                extensions.Add(normalized!);
        }

        Add(canonicalExtension);
        foreach (var alias in prediction.ExtensionAliases ?? Array.Empty<string>())
            Add(alias);
        return extensions;
    }

    private static bool CanLearnedPredictionFill(ContentTypeDetectionResult result, string? learnedExtension)
    {
        string? incompatibleEvidence = learnedExtension switch
        {
            "xml" => Signatures.EmbeddedXmlDeclaration,
            "vbs" => Signatures.PipeAssignmentList,
            _ => null
        };
        if (incompatibleEvidence != null && result.ReasonDetails?.Split(';').Contains(incompatibleEvidence) == true) return false;

        if (string.IsNullOrWhiteSpace(result.Extension))
            return true;

        if (!result.Confidence.Equals("Low", StringComparison.OrdinalIgnoreCase))
            return false;

        return result.Extension.Equals("txt", StringComparison.OrdinalIgnoreCase) ||
               result.Extension.Equals("text", StringComparison.OrdinalIgnoreCase) ||
               result.Reason.IndexOf("bias:decl:", StringComparison.OrdinalIgnoreCase) >= 0 &&
               !DangerousExtensions.IsDangerous(result.Extension);
    }

    private static bool ExtensionsEquivalent(string? left, string? right)
    {
        if (string.IsNullOrWhiteSpace(left) || string.IsNullOrWhiteSpace(right))
            return false;
        var leftValue = left!;
        var rightValue = right!;
        if (leftValue.Equals(rightValue, StringComparison.OrdinalIgnoreCase))
            return true;
        return (leftValue.Equals("jpeg", StringComparison.OrdinalIgnoreCase) &&
                rightValue.Equals("jpg", StringComparison.OrdinalIgnoreCase)) ||
               (leftValue.Equals("jpg", StringComparison.OrdinalIgnoreCase) &&
                rightValue.Equals("jpeg", StringComparison.OrdinalIgnoreCase)) ||
               (leftValue.Equals("yaml", StringComparison.OrdinalIgnoreCase) &&
                rightValue.Equals("yml", StringComparison.OrdinalIgnoreCase)) ||
               (leftValue.Equals("yml", StringComparison.OrdinalIgnoreCase) &&
                rightValue.Equals("yaml", StringComparison.OrdinalIgnoreCase)) ||
               (leftValue.Equals("tif", StringComparison.OrdinalIgnoreCase) &&
                rightValue.Equals("tiff", StringComparison.OrdinalIgnoreCase)) ||
               (leftValue.Equals("tiff", StringComparison.OrdinalIgnoreCase) &&
                rightValue.Equals("tif", StringComparison.OrdinalIgnoreCase)) ||
               (leftValue.Equals("bat", StringComparison.OrdinalIgnoreCase) &&
                rightValue.Equals("cmd", StringComparison.OrdinalIgnoreCase)) ||
               (leftValue.Equals("cmd", StringComparison.OrdinalIgnoreCase) &&
                rightValue.Equals("bat", StringComparison.OrdinalIgnoreCase));
    }

    private static string LearnedConfidence(double probability)
        => probability >= 0.90 ? "High" : probability >= 0.70 ? "Medium" : "Low";

    private static ContentTypeDetectionResult CreateUnknownDetection()
        => new()
        {
            Extension = string.Empty,
            MimeType = string.Empty,
            Confidence = "Low",
            Reason = "unknown"
        };

    private static string? EmptyToNull(string? value)
        => string.IsNullOrWhiteSpace(value) ? null : value;
}
